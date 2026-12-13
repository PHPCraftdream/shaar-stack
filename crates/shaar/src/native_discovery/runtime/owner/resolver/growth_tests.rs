// Copyright 2026 PHPCRAFTdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Regression cases for the growth-classified cache miss (the exact typed
//! empty-record miss observed while the ordinary DHT routing table strictly grew
//! between the walk's concurrent baseline reading and the post-receipt reading).
//!
//! The measurement cases exercise the production sampler (`routing_size` /
//! `bounded_count`) against a real DHT actor and scripted cutoff futures; the
//! schedule cases run on paused Tokio time with gated, scripted walks.

#[path = "growth_tests/measurement.rs"]
mod measurement;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

use super::lookup::{bounded_count, grew, sample_cutoff};
use crate::native_discovery::policy::RecordError;
use crate::native_discovery::runtime::owner::{ResolveError, RuntimeError};
use crate::startup::resources::{HeldLookup, Status, lookup_outcome};

/// Every wait is bounded by this virtual timeout, so a regression cannot hang the case.
const SETTLE: Duration = Duration::from_secs(10);

/// One scripted walk outcome, in the order the walks are started.
type Script = Vec<Result<Vec<SocketAddr>, RuntimeError>>;

/// The typed empty-record miss of the product, built by enum structure — never a
/// string token.
fn miss() -> Result<Vec<SocketAddr>, RuntimeError> {
    Err(RuntimeError::Resolve(ResolveError::Policy(
        RecordError::CacheMiss,
    )))
}

/// The growth-classified miss: the same empty walk, annotated by the measurement.
fn growth_miss() -> Result<Vec<SocketAddr>, RuntimeError> {
    Err(RuntimeError::Resolve(ResolveError::CacheMissAfterGrowth))
}

/// A found record with one address, so the line reads `record=1`.
fn found() -> Result<Vec<SocketAddr>, RuntimeError> {
    Ok(vec![
        "203.0.113.7:9001".parse::<SocketAddr>().expect("address"),
    ])
}

/// One scripted walk: its release gate and its result.
type Scripted = (oneshot::Receiver<()>, Result<Vec<SocketAddr>, RuntimeError>);

/// The shared walk harness: counters, per-walk start/settled instants, per-walk
/// cutoffs, gates and scripted results. `active` is the real in-flight counter;
/// `completed`, `cancelled` and `failed` are distinct — a deadline cut drops the
/// gated attempt, so its guard cancels without completing or failing.
struct Walks {
    started: usize,
    completed: usize,
    cancelled: usize,
    failed: usize,
    active: usize,
    starts: Vec<Instant>,
    ends: Vec<Instant>,
    cutoffs: Vec<Instant>,
    pending: Vec<Scripted>,
    signal: mpsc::Sender<()>,
}

fn lock(walks: &Mutex<Walks>) -> MutexGuard<'_, Walks> {
    walks.lock().unwrap_or_else(PoisonError::into_inner)
}

/// RAII guard of one begun walk: `complete` records the settled instant and the
/// completion/failure counters; a drop without `complete` — the deadline cut that
/// drops the gated attempt — cancels the walk and still drops `active`.
struct WalkGuard {
    walks: Arc<Mutex<Walks>>,
    settled: bool,
}

impl WalkGuard {
    fn complete(&mut self, result: &Result<Vec<SocketAddr>, RuntimeError>) {
        self.settled = true;
        let mut walks = lock(&self.walks);
        walks.completed += 1;
        if result.is_err() {
            walks.failed += 1;
        }
        walks.ends.push(Instant::now());
    }
}

impl Drop for WalkGuard {
    fn drop(&mut self) {
        let mut walks = lock(&self.walks);
        walks.active -= 1;
        if !self.settled {
            walks.cancelled += 1;
        }
    }
}

/// Begins one walk: counts it, records its start and cutoff, signals the test,
/// takes its script, and hands back the walk's guard, gate and scripted result.
fn begin_walk(
    harness: &Arc<Mutex<Walks>>,
    walk_deadline: Instant,
) -> (
    WalkGuard,
    oneshot::Receiver<()>,
    Result<Vec<SocketAddr>, RuntimeError>,
) {
    let mut walks = lock(harness);
    walks.started += 1;
    walks.active += 1;
    walks.starts.push(Instant::now());
    walks.cutoffs.push(walk_deadline);
    walks.signal.try_send(()).expect("the start fits the bound");
    let (gate, result) = walks.pending.remove(0);
    let guard = WalkGuard {
        walks: Arc::clone(harness),
        settled: false,
    };
    (guard, gate, result)
}

/// A retrying held lookup whose walks are gated and scripted, with the kept status
/// sender.
struct Fixture {
    lookup: HeldLookup<Vec<SocketAddr>>,
    walks: Arc<Mutex<Walks>>,
    started: mpsc::Receiver<()>,
    /// One-shot gates stay in `Option` slots: `send` consumes the sender, so each
    /// gate can be taken exactly once out of its indexed slot.
    gates: Vec<Option<oneshot::Sender<()>>>,
    _status: watch::Sender<Status>,
}

/// Releases the gated walk `index` exactly once, taking its one-shot sender out of
/// the slot.
fn release_gate(gates: &mut [Option<oneshot::Sender<()>>], index: usize, label: &str) {
    gates
        .get_mut(index)
        .and_then(Option::take)
        .expect(label)
        .send(())
        .expect(label);
}

/// Builds the retrying fixture: every walk blocks on its gate and returns its
/// scripted result.
fn growth_fixture(script: Script) -> Fixture {
    // At most four walks ever start, so a bounded channel of four cannot drop a
    // signal unless a regression starts a fifth walk (the script would panic).
    let (signal, started) = mpsc::channel(4);
    let mut gates = Vec::new();
    let mut pending = Vec::new();
    for result in script {
        let (gate, wait) = oneshot::channel();
        gates.push(Some(gate));
        pending.push((wait, result));
    }
    let walks = Arc::new(Mutex::new(Walks {
        started: 0,
        completed: 0,
        cancelled: 0,
        failed: 0,
        active: 0,
        starts: Vec::new(),
        ends: Vec::new(),
        cutoffs: Vec::new(),
        pending,
        signal,
    }));
    let (_status, status_rx) = watch::channel(Status::Pending);
    let harness = Arc::clone(&walks);
    let lookup = HeldLookup::spawn_retrying(
        move |walk_deadline| {
            let harness = Arc::clone(&harness);
            async move {
                let (mut guard, gate, result) = begin_walk(&harness, walk_deadline);
                let _ = gate.await;
                guard.complete(&result);
                result
            }
        },
        |answer| lookup_outcome(answer.as_ref().map_or(0, Vec::len), answer.as_ref().err()),
        status_rx,
    );
    Fixture {
        lookup,
        walks,
        started,
        gates,
        _status,
    }
}

/// Receives one walk-start signal, bounded so a regression cannot hang the case.
async fn expect_start(started: &mut mpsc::Receiver<()>) {
    tokio::time::timeout(Duration::from_secs(60), started.recv())
        .await
        .expect("the walk starts inside the bound")
        .expect("start signal");
}

/// Asserts that no walk starts within the virtual window (the paused clock
/// advances it).
async fn assert_no_start(started: &mut mpsc::Receiver<()>, window: Duration) {
    match tokio::time::timeout(window, started.recv()).await {
        Err(_) => {}
        Ok(Some(())) => panic!("a walk started when none was allowed"),
        Ok(None) => panic!("the start signal channel closed"),
    }
}

/// The first dial stops waiting after one virtual second and keeps the lookup
/// marked late.
async fn first_dial_gives_up(fix: &mut Fixture) {
    expect_start(&mut fix.started).await;
    let begin = Instant::now();
    let answer = tokio::time::timeout(
        Duration::from_secs(5),
        fix.lookup.wait(begin + Duration::from_secs(1)),
    )
    .await
    .expect("the bounded wait settles");
    assert!(
        answer.is_none(),
        "the first dial stops waiting empty-handed"
    );
}

/// The growth-classified miss renders the identical `policy:CacheMiss` trace token
/// as its plain sibling: one token for every empty-record miss, on the lookup line
/// and on the owner trace alike.
#[test]
fn the_growth_miss_trace_text_is_the_plain_cache_miss_token() {
    let growth = RuntimeError::Resolve(ResolveError::CacheMissAfterGrowth);
    let plain = RuntimeError::Resolve(ResolveError::Policy(RecordError::CacheMiss));
    assert_eq!(growth.trace_token(), plain.trace_token());
    assert_eq!(growth.trace_token(), "policy:CacheMiss");
}

/// The measurement decision is strict `after > before` over the ordinary
/// routing-table readings only: an actual responder joining the table qualifies,
/// an equal or shrinking table — including a referral-only change, since the
/// signed-peers table is never counted — and any absent, failed or late reading
/// on either side do not.
#[test]
fn growth_is_strict_after_over_before_on_the_ordinary_table() {
    assert!(grew(Some(3), Some(7)), "a strictly larger table qualifies");
    assert!(!grew(Some(3), Some(3)), "an equal table is negative");
    assert!(!grew(Some(7), Some(3)), "a shrinking table is negative");
    assert!(!grew(None, Some(7)), "a missing baseline is negative");
    assert!(!grew(Some(3), None), "a missing end reading is negative");
    assert!(!grew(None, None), "two missing readings are negative");
}

/// The production sampling wrapper keeps only a reading that settles within its
/// cutoff; a failed or late reading is `None`. Paused time: cutoff 50 ms, source
/// 200 ms.
#[tokio::test(start_paused = true)]
async fn the_sampler_keeps_only_an_in_time_reading() {
    let cutoff = Instant::now() + Duration::from_millis(50);
    let in_time = bounded_count(async { Some(7_usize) }, cutoff).await;
    assert_eq!(in_time, Some(7), "an in-time reading maps to its count");
    let failed = bounded_count(async { None }, cutoff).await;
    assert_eq!(failed, None, "a failed reading is absent");
    let late = bounded_count(
        async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Some(9_usize)
        },
        cutoff,
    )
    .await;
    assert_eq!(late, None, "a late reading is cut off");
}

/// One size reading is bounded 250 ms from now, never past the walk deadline: a
/// late reading (the deadline nearer than the bound) is cut at the deadline.
#[tokio::test]
async fn the_growth_sample_cutoff_is_capped_by_the_walk_deadline() {
    let now = Instant::now();
    let far = now + Duration::from_secs(30);
    assert_eq!(
        sample_cutoff(now, far),
        now + Duration::from_millis(250),
        "the 250 ms bound applies inside the deadline",
    );
    let near = now + Duration::from_millis(40);
    assert_eq!(
        sample_cutoff(now, near),
        near,
        "the deadline caps the bound",
    );
}

/// Growth versus a plain miss, side by side, with exact settled-vs-start instants:
/// the growth miss's second walk starts at the first walk's end instant (zero
/// pause); the plain miss's second walk starts exactly five seconds after it.
#[tokio::test(start_paused = true)]
async fn a_growth_miss_walks_again_immediately_while_a_plain_miss_waits_five_seconds() {
    // The growth miss: the second walk starts exactly when the first ended.
    {
        let mut fix = growth_fixture(vec![growth_miss(), found()]);
        first_dial_gives_up(&mut fix).await;
        release_gate(&mut fix.gates, 0, "release the first walk");
        expect_start(&mut fix.started).await;
        {
            let walks = lock(&fix.walks);
            assert_eq!(walks.started, 2, "the second walk starts");
            assert_eq!(
                walks.starts[1], walks.ends[0],
                "the growth miss walks again at the first walk's end instant",
            );
        }
        release_gate(&mut fix.gates, 1, "release the second walk");
        let answer = tokio::time::timeout(
            SETTLE,
            fix.lookup.wait(Instant::now() + Duration::from_secs(30)),
        )
        .await
        .expect("the later dial settles")
        .expect("the later dial receives the record");
        assert!(answer.1.is_ok(), "the later dial collects the found record");
        tokio::time::timeout(SETTLE, fix.lookup.finish())
            .await
            .expect("the lookup task exits after the found walk");
        assert_eq!(lock(&fix.walks).started, 2, "no third walk");
        let lines = fix.lookup.taken_lines();
        assert_eq!(lines.len(), 2, "one line per completed walk");
        assert!(
            lines[0].contains("outcome=failed:policy:CacheMiss record=0 late=yes"),
            "the growth miss renders the shared token, got {}",
            lines[0],
        );
    }
    // The plain miss: the second walk starts exactly five seconds after the first
    // walk ended.
    {
        let mut fix = growth_fixture(vec![miss(), found()]);
        first_dial_gives_up(&mut fix).await;
        release_gate(&mut fix.gates, 0, "release the first walk");
        expect_start(&mut fix.started).await;
        {
            let walks = lock(&fix.walks);
            assert_eq!(walks.started, 2, "the second walk starts");
            assert_eq!(
                walks.starts[1],
                walks.ends[0] + Duration::from_secs(5),
                "the plain miss starts exactly five seconds after the first end",
            );
        }
        release_gate(&mut fix.gates, 1, "release the second walk");
        let answer = tokio::time::timeout(
            SETTLE,
            fix.lookup.wait(Instant::now() + Duration::from_secs(30)),
        )
        .await
        .expect("the later dial settles")
        .expect("the later dial receives the record");
        assert!(answer.1.is_ok(), "the later dial collects the found record");
        tokio::time::timeout(SETTLE, fix.lookup.finish())
            .await
            .expect("the lookup task exits after the found walk");
    }
}

/// The growth miss shares the plain miss's budget: exactly four walks run, each
/// subsequent walk starting at the previous walk's end instant (zero pause), no
/// fifth walk even far past the sixty-second deadline, final dial typed growth.
#[tokio::test(start_paused = true)]
async fn the_growth_miss_shares_the_four_walk_budget() {
    let mut fix = growth_fixture(vec![
        growth_miss(),
        growth_miss(),
        growth_miss(),
        growth_miss(),
    ]);
    first_dial_gives_up(&mut fix).await;
    // All four walks run back to back: release each gate as its walk is running.
    release_gate(&mut fix.gates, 0, "release the first walk");
    expect_start(&mut fix.started).await;
    release_gate(&mut fix.gates, 1, "release the second walk");
    expect_start(&mut fix.started).await;
    release_gate(&mut fix.gates, 2, "release the third walk");
    expect_start(&mut fix.started).await;
    release_gate(&mut fix.gates, 3, "release the fourth walk");
    tokio::time::timeout(SETTLE, fix.lookup.finish())
        .await
        .expect("the lookup task exits after the fourth walk");
    {
        let walks = lock(&fix.walks);
        assert_eq!(
            walks.started, 4,
            "exactly 1 + CACHE_MISS_RETRIES walks, no fifth",
        );
        assert_eq!(walks.completed, 4, "all four walks finished");
        assert_eq!(walks.cancelled, 0, "no walk was cancelled");
        assert_eq!(walks.failed, 4, "every growth walk is a miss");
        assert_eq!(walks.active, 0, "no walk is left in flight");
        assert_eq!(
            walks.starts[1] - walks.starts[0],
            Duration::from_secs(1),
            "the first retry starts at the give-up instant, one second in",
        );
        for index in 1..walks.started {
            assert_eq!(
                walks.starts[index],
                walks.ends[index - 1],
                "each growth retry starts exactly at the previous walk's end",
            );
        }
    }
    // The clock runs far past the deadline: only the attempt cap prevents a fifth
    // walk (a fifth walk would also panic on the exhausted script).
    assert_no_start(&mut fix.started, Duration::from_secs(60)).await;
    assert_eq!(lock(&fix.walks).started, 4, "still exactly four walks");
    let answer = tokio::time::timeout(
        SETTLE,
        fix.lookup.wait(Instant::now() + Duration::from_secs(30)),
    )
    .await
    .expect("the final dial settles")
    .expect("the final dial receives the terminal answer");
    assert!(
        matches!(
            answer.1,
            Err(RuntimeError::Resolve(ResolveError::CacheMissAfterGrowth))
        ),
        "the final dial collects the typed growth miss",
    );
    let lines = fix.lookup.taken_lines();
    assert_eq!(lines.len(), 4, "one line per completed walk");
    for line in &lines {
        assert!(
            line.contains("outcome=failed:policy:CacheMiss record=0 late=yes"),
            "every growth walk is reported late as the shared token, got {line}",
        );
    }
}

/// Both miss discriminants draw on the one budget, each with its own pause, with
/// exact settled-vs-start instants: a growth miss walks again at the previous
/// walk's end, a plain miss exactly five seconds after it.
#[tokio::test(start_paused = true)]
async fn growth_and_plain_pauses_interleave_inside_one_budget() {
    let mut fix = growth_fixture(vec![growth_miss(), miss(), growth_miss(), found()]);
    first_dial_gives_up(&mut fix).await;
    release_gate(&mut fix.gates, 0, "release the first walk");
    expect_start(&mut fix.started).await;
    {
        let walks = lock(&fix.walks);
        assert_eq!(
            walks.starts[1], walks.ends[0],
            "the growth miss walks again at the first walk's end",
        );
    }
    release_gate(&mut fix.gates, 1, "release the second walk");
    expect_start(&mut fix.started).await;
    {
        let walks = lock(&fix.walks);
        assert_eq!(
            walks.starts[2],
            walks.ends[1] + Duration::from_secs(5),
            "the plain miss starts exactly five seconds after the second end",
        );
    }
    release_gate(&mut fix.gates, 2, "release the third walk");
    expect_start(&mut fix.started).await;
    {
        let walks = lock(&fix.walks);
        assert_eq!(
            walks.starts[3], walks.ends[2],
            "the second growth miss walks again at the third walk's end",
        );
    }
    release_gate(&mut fix.gates, 3, "release the fourth walk");
    let answer = tokio::time::timeout(
        SETTLE,
        fix.lookup.wait(Instant::now() + Duration::from_secs(30)),
    )
    .await
    .expect("the later dial settles")
    .expect("the later dial receives the record");
    assert!(
        answer.1.is_ok(),
        "the found fourth walk is terminal and collectible",
    );
    tokio::time::timeout(SETTLE, fix.lookup.finish())
        .await
        .expect("the lookup task exits after the found walk");
    let walks = lock(&fix.walks);
    assert_eq!(walks.started, 4, "the budget held four walks");
    assert_eq!(walks.cancelled, 0, "no walk was cancelled");
    assert_eq!(walks.failed, 3, "three miss walks failed");
    assert_eq!(walks.completed, 4, "all four walks settled");
    let lines = fix.lookup.taken_lines();
    assert_eq!(lines.len(), 4, "one line per completed walk");
    for line in &lines[..3] {
        assert!(
            line.contains("outcome=failed:policy:CacheMiss record=0 late=yes"),
            "both miss discriminants render the shared token, got {line}",
        );
    }
}

/// The deadline boundary of the zero-pause growth retry, hand-derived. Walk one
/// begins at 0 s (cutoff min(60 s, 30 s)), settles at 24 s; walk two starts at
/// 29 s (cutoff min(60 s, 59 s) = 59 s); walk three starts at 34 s with cutoff
/// min(60 s, 64 s) = the shared 60 s mark.
///
/// Growth cases: the third walk is a growth miss gated until 59.2 s, then 59.0 s.
/// The zero pause computes the start at the settle instant itself (both < 60 s),
/// so the fourth walk starts at the third walk's end, is capped at the 60 s mark
/// and cut there. The literal "no start at 59.2 s" reading is inconsistent with
/// the zero pause (59.2 s < 60 s computes a valid immediate start), so it is not
/// asserted; the genuine no-start boundary is the plain miss below.
///
/// Plain case: the third walk is a plain miss gated until 59.2 s. Its retry
/// computes a start at 59.2 s + 5 s = 64.2 s, at or after the 60 s deadline, so
/// no fourth walk ever starts: the task parks until the 60 s mark and stops, and
/// the stored terminal miss stays collectible.
#[tokio::test(start_paused = true)]
async fn growth_walks_at_once_before_the_deadline_while_a_paused_start_past_it_never_starts() {
    // Measured from the third walk's start at 34 s: 25.2 s is 59.2 s, 25 s is 59.0 s.
    for settle_delay in [Duration::from_millis(25_200), Duration::from_secs(25)] {
        let mut fix = growth_fixture(vec![miss(), miss(), growth_miss(), miss()]);
        first_dial_gives_up(&mut fix).await;
        // Walk one settles at 24 s; the five-second pause starts walk two at 29 s.
        tokio::time::sleep_until(Instant::now() + Duration::from_secs(23)).await;
        release_gate(&mut fix.gates, 0, "release the first walk");
        expect_start(&mut fix.started).await;
        // Walk two settles at 29 s; the pause starts walk three at 34 s.
        release_gate(&mut fix.gates, 1, "release the second walk");
        expect_start(&mut fix.started).await;
        {
            let walks = lock(&fix.walks);
            assert_eq!(
                walks.starts[2],
                walks.ends[1] + Duration::from_secs(5),
                "the plain pause starts the third walk at 34 s",
            );
            assert_eq!(
                walks.cutoffs[2] - walks.starts[0],
                Duration::from_secs(60),
                "the third walk is already capped at the deadline mark",
            );
        }
        // The growth miss settles strictly before the deadline.
        tokio::time::sleep_until(Instant::now() + settle_delay).await;
        release_gate(&mut fix.gates, 2, "release the third walk");
        expect_start(&mut fix.started).await;
        {
            let walks = lock(&fix.walks);
            assert_eq!(
                walks.starts[3], walks.ends[2],
                "the fourth walk starts at the third walk's end (zero pause)",
            );
            assert!(
                walks.starts[3] - walks.starts[0] < Duration::from_secs(60),
                "no walk ever starts at or after the deadline",
            );
            assert_eq!(
                walks.cutoffs[3] - walks.starts[0],
                Duration::from_secs(60),
                "the fourth walk is capped at the shared deadline mark",
            );
        }
        // The fourth walk is gated past the deadline: the cutoff stops it there.
        // Bare `finish`, no `timeout` wrapper: on the paused clock the only
        // pending timer is the walk's own 60 s cutoff, so the await auto-advances
        // exactly to the deadline; a wrapper would plant a competing +10 s timer
        // that could win an auto-advance before the caller is polled, drifting
        // the end instant below past the task's true end.
        fix.lookup.finish().await.expect("the lookup task exits at the absolute deadline");
        {
            let walks = lock(&fix.walks);
            assert_eq!(walks.started, 4, "no fifth walk follows the deadline cut");
            assert_eq!(walks.completed, 3, "the three settled walks");
            assert_eq!(walks.cancelled, 1, "the cut walk cancelled");
            assert_eq!(walks.failed, 3, "each settled miss walk is a failure");
            assert_eq!(
                walks.completed + walks.cancelled,
                walks.started,
                "every started walk settled or was cancelled",
            );
            assert_eq!(walks.ends.len(), 3, "only settled walks record an end");
            assert_eq!(walks.active, 0, "no walk is left in flight");
            // The cut walk is cancelled, so no completion is asserted; the
            // task's END instant is asserted instead. Hand-derived: begun at 0 s,
            // the give-up dial ends at 1 s, walk one settles at 24 s, the 5 s
            // pause starts walk two at 29 s, walk three starts at 34 s and
            // settles at 59.0/59.2 s, the zero pause starts walk four at once
            // with cutoff min(60 s, now + 30 s) = 60 s, and the gate stays shut —
            // the task ends exactly 60 s after lookup start (`starts[0]`, the
            // same virtual instant as the task's own `begun`: no timer fires
            // between spawn and the first walk's begin).
            assert_eq!(
                Instant::now() - walks.starts[0],
                Duration::from_secs(60),
                "the retry task ends exactly at the 60 s lookup deadline",
            );
        }
        assert_no_start(&mut fix.started, Duration::from_secs(30)).await;
        let answer = tokio::time::timeout(
            SETTLE,
            fix.lookup.wait(Instant::now() + Duration::from_secs(30)),
        )
        .await
        .expect("the final dial settles")
        .expect("the final dial receives the terminal answer");
        assert!(
            matches!(answer.1, Err(RuntimeError::DeadlineExceeded)),
            "the final dial collects the deadline result of the cut walk",
        );
        let lines = fix.lookup.taken_lines();
        assert_eq!(lines.len(), 4, "one line per completed or cut walk");
        for line in &lines[..3] {
            assert!(
                line.contains("outcome=failed:policy:CacheMiss record=0 late=yes"),
                "every completed miss walk renders the shared token, got {line}",
            );
        }
        assert!(
            lines[3].contains("outcome=failed:deadline") && lines[3].contains("late=yes"),
            "the walk cut at the deadline reports the terminal line, got {}",
            lines[3],
        );
    }
    // The genuine no-start boundary: a plain miss settling at 59.2 s computes a
    // paused start at 64.2 s, past the 60 s deadline, so no fourth walk starts.
    {
        let mut fix = growth_fixture(vec![miss(), miss(), miss()]);
        first_dial_gives_up(&mut fix).await;
        tokio::time::sleep_until(Instant::now() + Duration::from_secs(23)).await;
        release_gate(&mut fix.gates, 0, "release the first walk");
        expect_start(&mut fix.started).await;
        release_gate(&mut fix.gates, 1, "release the second walk");
        expect_start(&mut fix.started).await;
        tokio::time::sleep_until(Instant::now() + Duration::from_millis(25_200)).await;
        release_gate(&mut fix.gates, 2, "release the third walk");
        // The retry parks until min(59.2 s + 5 s, 60 s) = 60 s and stops there;
        // on the paused clock bare `finish` (no `timeout` wrapper — a wrapper
        // would plant a competing +10 s timer that could win an auto-advance
        // and drift the end instant below) auto-advances to that timer.
        fix.lookup.finish().await.expect("the lookup task exits at the absolute deadline");
        {
            let walks = lock(&fix.walks);
            assert_eq!(walks.started, 3, "no fourth walk ever started");
            assert_eq!(walks.cancelled, 0, "no walk was cancelled");
            assert_eq!(walks.failed, 3, "all three settled walks are misses");
            assert_eq!(walks.ends.len(), 3, "all three walks were recorded");
            assert_eq!(walks.active, 0, "no walk is left in flight");
            // Hand-derived end: lookup begun at 0 s, walks settle at 24 s, 29 s
            // and 59.2 s; the plain miss computes 59.2 s + 5 s = 64.2 s, at or
            // past the 60 s deadline, so the task parks until exactly 60 s —
            // measured from `starts[0]`, the lookup's own start instant.
            assert_eq!(
                Instant::now() - walks.starts[0],
                Duration::from_secs(60),
                "the retry task ends exactly at the 60 s lookup deadline",
            );
        }
        assert_no_start(&mut fix.started, Duration::from_secs(30)).await;
        let answer = tokio::time::timeout(
            SETTLE,
            fix.lookup.wait(Instant::now() + Duration::from_secs(30)),
        )
        .await
        .expect("the final dial settles")
        .expect("the final dial receives the terminal answer");
        assert!(
            matches!(
                answer.1,
                Err(RuntimeError::Resolve(ResolveError::Policy(
                    RecordError::CacheMiss
                )))
            ),
            "the final dial collects the stored terminal plain miss",
        );
        let lines = fix.lookup.taken_lines();
        assert_eq!(lines.len(), 3, "one line per completed walk");
        for line in &lines {
            assert!(
                line.contains("outcome=failed:policy:CacheMiss record=0 late=yes"),
                "every completed miss walk renders the shared token, got {line}",
            );
        }
    }
}
