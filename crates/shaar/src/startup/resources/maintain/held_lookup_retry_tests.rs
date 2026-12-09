//! Regression cases for the held lookup's bounded cache-miss retry (leaf LOOKUP-RETRY-1).
//!
//! Every case runs on paused Tokio time, so the five-second pauses and the sixty-second
//! deadline elapse virtually and never as real sleeps. Each walk is gated by a handshake and
//! returns a scripted result, and the walk counters are the counterfactual oracles: a
//! regression that retries the wrong outcome, starts walks outside the budget, overlaps two
//! walks, or walks past the absolute deadline makes an assertion fail.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

/// Every wait is bounded by this virtual timeout, so a regression cannot hang the case.
const SETTLE: Duration = Duration::from_secs(10);

use super::held_lookup::HeldLookup;
use crate::native_discovery::RecordError;
use crate::native_discovery::runtime::owner::{ResolveError, RuntimeError};
use crate::startup::resources::Status;
use crate::startup::resources::lookup_outcome;

/// One scripted walk outcome, in the order the walks are started.
type Script = Vec<Result<Vec<SocketAddr>, RuntimeError>>;

/// The typed cache miss of the product, built by enum structure — never a string token.
fn miss() -> Result<Vec<SocketAddr>, RuntimeError> {
    Err(RuntimeError::Resolve(ResolveError::Policy(
        RecordError::CacheMiss,
    )))
}

/// A found record with one address, so the line reads `record=1`.
fn found() -> Result<Vec<SocketAddr>, RuntimeError> {
    Ok(vec![
        "203.0.113.7:9001".parse::<SocketAddr>().expect("address"),
    ])
}

/// The shared walk harness: counters, per-walk start instants, per-walk deadlines, gates and
/// scripted results.
struct Walks {
    started: usize,
    /// Walks that ran to completion (their `end` ran); a walk cut by a deadline never does.
    completed: usize,
    active: usize,
    most_active: usize,
    starts: Vec<Instant>,
    deadlines: Vec<Instant>,
    pending: Vec<(oneshot::Receiver<()>, Result<Vec<SocketAddr>, RuntimeError>)>,
    signal: mpsc::Sender<()>,
}

impl Walks {
    /// Begins one walk: counts it, records its start and its passed deadline, signals the
    /// test, takes its script.
    fn begin(
        &mut self,
        walk_deadline: Instant,
    ) -> (oneshot::Receiver<()>, Result<Vec<SocketAddr>, RuntimeError>) {
        self.started += 1;
        self.active += 1;
        self.most_active = self.most_active.max(self.active);
        self.starts.push(Instant::now());
        self.deadlines.push(walk_deadline);
        self.signal.try_send(()).expect("the start fits the bound");
        self.pending.remove(0)
    }

    /// Ends one walk, so an overlap between two walks raises `most_active` above one.
    fn end(&mut self) {
        self.active -= 1;
        self.completed += 1;
    }
}

fn lock(walks: &Mutex<Walks>) -> MutexGuard<'_, Walks> {
    walks.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A retrying held lookup whose walks are gated and scripted, with the kept status sender.
struct Fixture {
    lookup: HeldLookup<Vec<SocketAddr>>,
    walks: Arc<Mutex<Walks>>,
    started: mpsc::Receiver<()>,
    /// One-shot gates stay in `Option` slots: `send` consumes the sender, so each gate can
    /// be taken exactly once out of its indexed slot.
    gates: Vec<Option<oneshot::Sender<()>>>,
    _status: watch::Sender<Status>,
}

/// Releases the gated walk `index` exactly once, taking its one-shot sender out of the slot.
fn release_gate(gates: &mut [Option<oneshot::Sender<()>>], index: usize, label: &str) {
    gates
        .get_mut(index)
        .and_then(Option::take)
        .expect(label)
        .send(())
        .expect(label);
}

/// Builds the retrying fixture: every walk blocks on its gate and returns its scripted result.
fn retry_fixture(script: Script) -> Fixture {
    // At most four walks ever start, so a bounded channel of four cannot drop a signal
    // unless a regression starts a fifth walk.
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
        active: 0,
        most_active: 0,
        starts: Vec::new(),
        deadlines: Vec::new(),
        pending,
        signal,
    }));
    let (_status, status_rx) = watch::channel(Status::Pending);
    let harness = Arc::clone(&walks);
    let lookup = HeldLookup::spawn_retrying(
        move |walk_deadline| {
            let harness = Arc::clone(&harness);
            async move {
                let (gate, result) = lock(&harness).begin(walk_deadline);
                let _ = gate.await;
                lock(&harness).end();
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

/// Asserts that no walk starts within the virtual window (the paused clock advances it).
async fn assert_no_start(started: &mut mpsc::Receiver<()>, window: Duration) {
    match tokio::time::timeout(window, started.recv()).await {
        Err(_) => {}
        Ok(Some(())) => panic!("a walk started when none was allowed"),
        Ok(None) => panic!("the start signal channel closed"),
    }
}

/// The first dial stops waiting after one virtual second and keeps the lookup marked late.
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

/// LOOKUP-RETRY-1a: the miss arrives after the dial gave up; the retry pause elapses before
/// the second walk, the late publication is then found, both walks emit one `late=yes` line
/// each, and a later dial collects the stored record without a third walk.
#[tokio::test(start_paused = true)]
async fn cache_miss_retries_after_pause_and_finds_a_late_publication() {
    let mut fix = retry_fixture(vec![miss(), found()]);
    first_dial_gives_up(&mut fix).await;
    // The gated first walk now completes as the typed cache miss, after the dial gave up.
    release_gate(&mut fix.gates, 0, "release the first walk");
    expect_start(&mut fix.started).await;
    {
        let walks = lock(&fix.walks);
        assert_eq!(walks.started, 2, "the second walk starts");
        assert!(
            walks.starts[1] - walks.starts[0] >= Duration::from_secs(5),
            "the second walk starts only after the five-second pause"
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
    assert_eq!(
        fix.lookup.taken_lines(),
        vec![
            "shaar-client: record lookup outcome=failed:policy:CacheMiss \
             record=0 late=yes elapsed_ms=1000",
            "shaar-client: record lookup outcome=found record=1 late=yes elapsed_ms=6000",
        ],
        "one line per completed lookup, each late after the dial gave up",
    );
}

/// LOOKUP-RETRY-1b: the retry budget has two independent boundaries, both asserted here.
/// First the absolute sixty-second deadline cuts an in-flight third walk (no fourth walk,
/// the deadline result is collected). Then the four-walk cap: four misses finish before the
/// deadline (walks at 0 s, 6 s, 31 s, 56 s, the last completing at 59 s), exactly four walks
/// run and no fifth starts even far past sixty seconds.
#[tokio::test(start_paused = true)]
async fn cache_miss_retry_budget_is_bounded() {
    // Boundary one: the absolute deadline cuts an in-flight walk at three of four.
    {
        let mut fix = retry_fixture(vec![miss(), miss(), miss()]);
        first_dial_gives_up(&mut fix).await;
        // Walk 1 ends as a miss one virtual second in; walk 2 runs at 6 s and walk 3 starts
        // at 31 s and is then held gated past the absolute deadline at 60 s.
        release_gate(&mut fix.gates, 0, "release the first walk");
        expect_start(&mut fix.started).await;
        tokio::time::sleep_until(Instant::now() + Duration::from_secs(20)).await;
        release_gate(&mut fix.gates, 1, "release the second walk");
        expect_start(&mut fix.started).await;
        tokio::time::sleep_until(Instant::now() + Duration::from_secs(40)).await;
        tokio::time::timeout(Duration::from_secs(10), fix.lookup.finish())
            .await
            .expect("the lookup task exits at the absolute deadline");
        {
            let walks = lock(&fix.walks);
            assert_eq!(walks.started, 3, "the deadline stops a fourth walk");
            assert_eq!(
                walks.starts[1] - walks.starts[0],
                Duration::from_secs(6),
                "the second walk starts at 6 s"
            );
            assert_eq!(
                walks.starts[2] - walks.starts[0],
                Duration::from_secs(31),
                "the third walk starts at 31 s"
            );
        }
        // No further walk starts, although the virtual clock runs far past the deadline.
        assert_no_start(&mut fix.started, Duration::from_secs(61)).await;
        assert_eq!(
            lock(&fix.walks).started,
            3,
            "still no walk after the deadline"
        );
        let answer = tokio::time::timeout(
            Duration::from_secs(10),
            fix.lookup.wait(Instant::now() + Duration::from_secs(30)),
        )
        .await
        .expect("the final dial settles")
        .expect("the final dial receives the terminal answer");
        assert!(
            matches!(answer.1, Err(RuntimeError::DeadlineExceeded)),
            "the final dial collects the deadline result"
        );
        let lines = fix.lookup.taken_lines();
        assert_eq!(lines.len(), 3, "one line per completed or cut walk");
        for line in &lines[..2] {
            assert!(
                line.contains("outcome=failed:policy:CacheMiss record=0 late=yes"),
                "every completed miss walk is reported late as the typed miss, got {line}"
            );
        }
        assert!(
            lines[2].contains("outcome=failed:deadline") && lines[2].contains("late=yes"),
            "the third walk cut at the deadline reports the terminal deadline line, got {}",
            lines[2]
        );
    }
    // Boundary two: the four-walk cap, with every miss finishing before the deadline.
    {
        let mut fix = retry_fixture(vec![miss(), miss(), miss(), miss()]);
        first_dial_gives_up(&mut fix).await;
        // Walk 1 misses at 1 s, walk 2 at 26 s, walk 3 at 51 s, walk 4 runs at 56 s and
        // misses at 59 s — still inside 60 s.
        release_gate(&mut fix.gates, 0, "release the first walk");
        expect_start(&mut fix.started).await;
        tokio::time::sleep_until(Instant::now() + Duration::from_secs(20)).await;
        release_gate(&mut fix.gates, 1, "release the second walk");
        expect_start(&mut fix.started).await;
        tokio::time::sleep_until(Instant::now() + Duration::from_secs(20)).await;
        release_gate(&mut fix.gates, 2, "release the third walk");
        expect_start(&mut fix.started).await;
        tokio::time::sleep_until(Instant::now() + Duration::from_secs(3)).await;
        release_gate(&mut fix.gates, 3, "release the fourth walk");
        tokio::time::timeout(Duration::from_secs(10), fix.lookup.finish())
            .await
            .expect("the lookup task exits after the fourth walk");
        {
            let walks = lock(&fix.walks);
            assert_eq!(
                walks.started, 4,
                "exactly 1 + CACHE_MISS_RETRIES walks, no fifth"
            );
            assert_eq!(
                walks.starts[1] - walks.starts[0],
                Duration::from_secs(6),
                "the second walk starts at 6 s"
            );
            assert_eq!(
                walks.starts[2] - walks.starts[0],
                Duration::from_secs(31),
                "the third walk starts at 31 s"
            );
            assert_eq!(
                walks.starts[3] - walks.starts[0],
                Duration::from_secs(56),
                "the fourth walk starts at 56 s"
            );
            assert_eq!(walks.most_active, 1, "the four walks never overlapped");
        }
        // No fifth walk starts even as the clock advances far past the sixty-second mark.
        assert_no_start(&mut fix.started, Duration::from_secs(61)).await;
        assert_eq!(lock(&fix.walks).started, 4, "still exactly four walks");
        let answer = tokio::time::timeout(
            Duration::from_secs(10),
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
            "the final dial collects the typed cache miss"
        );
        let lines = fix.lookup.taken_lines();
        assert_eq!(lines.len(), 4, "one line per completed walk");
        for line in &lines {
            assert!(
                line.contains("outcome=failed:policy:CacheMiss record=0 late=yes"),
                "every miss walk is reported late as the typed miss, got {line}"
            );
        }
    }
}

/// LOOKUP-RETRY-1c: aborting the holder while the retry pause runs cancels the sleep and
/// starts no further walk.
#[tokio::test(start_paused = true)]
async fn aborting_during_retry_pause_starts_no_more_lookups() {
    let mut fix = retry_fixture(vec![miss()]);
    first_dial_gives_up(&mut fix).await;
    release_gate(&mut fix.gates, 0, "release the first walk");
    // Wait for proof the first walk's line is out before aborting, so the case can never
    // abort before the report it asserts on was emitted.
    tokio::time::timeout(SETTLE, fix.lookup.first_line())
        .await
        .expect("the first walk's line is emitted");
    // The miss is reported and the task parks in the retry pause; abort it there.
    tokio::time::timeout(SETTLE, fix.lookup.abort_and_wait())
        .await
        .expect("the abort joins inside the bound");
    assert_eq!(lock(&fix.walks).started, 1, "only the first walk ran");
    assert_no_start(&mut fix.started, Duration::from_secs(60)).await;
    assert_eq!(
        fix.lookup.taken_lines(),
        vec![
            "shaar-client: record lookup outcome=failed:policy:CacheMiss \
             record=0 late=yes elapsed_ms=1000",
        ],
        "only the first walk was ever reported",
    );
}

/// LOOKUP-RETRY-1d: any other error ends the lookup on its first walk, with no retry.
#[tokio::test(start_paused = true)]
async fn other_errors_are_not_retried() {
    let mut fix = retry_fixture(vec![Err(RuntimeError::Closed)]);
    first_dial_gives_up(&mut fix).await;
    release_gate(&mut fix.gates, 0, "release the first walk");
    tokio::time::timeout(Duration::from_secs(10), fix.lookup.finish())
        .await
        .expect("the lookup task exits after the closed error");
    assert_eq!(lock(&fix.walks).started, 1, "a non-miss is never retried");
    assert_no_start(&mut fix.started, Duration::from_secs(30)).await;
    let answer = tokio::time::timeout(
        SETTLE,
        fix.lookup.wait(Instant::now() + Duration::from_secs(30)),
    )
    .await
    .expect("the later dial settles")
    .expect("the later dial collects the terminal error");
    assert!(
        matches!(answer.1, Err(RuntimeError::Closed)),
        "typed closed"
    );
    assert_eq!(
        fix.lookup.taken_lines(),
        vec!["shaar-client: record lookup outcome=failed:closed record=0 late=yes elapsed_ms=1000",],
        "one line for the one walk",
    );
}

/// LOOKUP-RETRY-1e: a found record ends the lookup on its first walk, reported by the still
/// waiting dial, with no retry. The found walk settles before the dial collects, and the
/// clock runs past where a retry pause would end, so a success that made a retry eligible
/// would start a second walk here — before any collection.
#[tokio::test(start_paused = true)]
async fn a_found_record_is_not_retried() {
    let mut fix = retry_fixture(vec![found()]);
    expect_start(&mut fix.started).await;
    release_gate(&mut fix.gates, 0, "release the first walk");
    // The found walk settles and the task exits while the dial has neither collected nor
    // given up: the record sits stored, uncollected, with the whole pause window elapsing.
    tokio::time::timeout(Duration::from_secs(10), fix.lookup.finish())
        .await
        .expect("the found walk settles before any collection");
    tokio::time::sleep_until(Instant::now() + Duration::from_secs(8)).await;
    assert_eq!(
        lock(&fix.walks).started,
        1,
        "a found record is never retried, even before collection"
    );
    assert_no_start(&mut fix.started, Duration::from_secs(30)).await;
    let answer = tokio::time::timeout(
        SETTLE,
        fix.lookup.wait(Instant::now() + Duration::from_secs(30)),
    )
    .await
    .expect("the waiting dial settles")
    .expect("the waiting dial collects the record");
    assert!(answer.1.is_ok(), "the waiting dial collects the record");
    assert_eq!(
        lock(&fix.walks).started,
        1,
        "still one walk after collection"
    );
    assert_eq!(
        fix.lookup.taken_lines(),
        vec!["shaar-client: record lookup outcome=found record=1 late=no elapsed_ms=0",],
        "the still waiting dial reported the found record as not late",
    );
}

/// LOOKUP-RETRY-1f: walks never overlap. The first walk is held past where a regression would
/// start its retry, and the active-walk counter must never rise above one.
#[tokio::test(start_paused = true)]
async fn retries_never_overlap_two_walks() {
    let mut fix = retry_fixture(vec![miss(), miss(), found()]);
    first_dial_gives_up(&mut fix).await;
    // The first walk is still gated; a concurrent retry would raise the active count here.
    tokio::time::sleep_until(Instant::now() + Duration::from_secs(5)).await;
    {
        let walks = lock(&fix.walks);
        assert_eq!(walks.started, 1, "the held walk is the only one so far");
        assert_eq!(walks.active, 1, "the gated walk is still active alone");
        assert_eq!(walks.most_active, 1, "no second walk ever ran concurrently");
    }
    release_gate(&mut fix.gates, 0, "release the first walk");
    expect_start(&mut fix.started).await;
    release_gate(&mut fix.gates, 1, "release the second walk");
    expect_start(&mut fix.started).await;
    release_gate(&mut fix.gates, 2, "release the third walk");
    tokio::time::timeout(SETTLE, fix.lookup.finish())
        .await
        .expect("the lookup task exits after the found walk");
    let walks = lock(&fix.walks);
    assert_eq!(walks.started, 3, "miss, miss, found — three walks");
    assert_eq!(walks.most_active, 1, "the walks never overlapped");
}

/// LOOKUP-RETRY-1h: a late mark racing the absolute deadline starts no retry. The miss
/// completes while the dial has not given up, the per-miss pause elapses, and the late mark
/// lands exactly at the sixty-second deadline. The biased select must not let the ready
/// `seen.changed` arm beat the ready deadline sleep and start another walk at or past the
/// deadline: the lookup exits with the stored miss intact — no retraction, no fabricated
/// line, no walk — and a later dial collects that stored miss (reporting its one `late=yes`
/// line itself, `elapsed_ms=0` since the walk completed at t=0).
#[tokio::test(start_paused = true)]
async fn late_mark_racing_the_absolute_deadline_starts_no_retry() {
    let mut fix = retry_fixture(vec![miss()]);
    expect_start(&mut fix.started).await;
    // The first walk completes as a miss at t=0 while `late` is false: the miss is
    // stored for the dial and the task parks in its five-second pause.
    release_gate(&mut fix.gates, 0, "release the first walk");
    assert_no_start(&mut fix.started, Duration::from_secs(2)).await;
    tokio::time::sleep_until(Instant::now() + Duration::from_secs(5)).await;
    assert_no_start(&mut fix.started, Duration::from_secs(2)).await;
    // Total elapsed so far is 9 s (2 + 5 + 2). To mark late exactly at the absolute
    // t=60 deadline, the next advance is 51 s: the late mark is pending when the
    // deadline sleep fires at the same instant.
    tokio::time::sleep_until(Instant::now() + Duration::from_secs(51)).await;
    fix.lookup.mark_late_for_tests();
    // Across the deadline: no walk starts and the task exits without a report.
    assert_no_start(&mut fix.started, Duration::from_secs(2)).await;
    tokio::time::timeout(Duration::from_secs(10), fix.lookup.finish())
        .await
        .expect("the lookup task exits at the deadline");
    assert_eq!(
        lock(&fix.walks).started,
        1,
        "no walk starts past the deadline"
    );
    assert!(
        fix.lookup.taken_lines().is_empty(),
        "no line is fabricated for the late mark at the deadline",
    );
    // The stored miss is still collectible: the next dial takes it as the last result and
    // reports the one `late=yes` line itself, without any further walk.
    let answer = tokio::time::timeout(
        SETTLE,
        fix.lookup.wait(Instant::now() + Duration::from_secs(30)),
    )
    .await
    .expect("the later dial settles")
    .expect("the later dial collects the stored miss");
    assert!(answer.1.is_err(), "the stored cache miss is collected");
    assert_eq!(lock(&fix.walks).started, 1, "still no second walk");
    assert_eq!(
        fix.lookup.taken_lines(),
        vec![
            "shaar-client: record lookup outcome=failed:policy:CacheMiss \
             record=0 late=yes elapsed_ms=0",
        ],
        "the collecting dial reports the stored miss once, late=yes at its took time",
    );
}

/// LOOKUP-RETRY-1g: a late mark that lands after the per-miss pause already elapsed starts
/// the retry immediately — the retry is not suppressed until the absolute deadline. The
/// first walk completes as a typed cache miss while the dial has not given up, the pause
/// expires with the miss still pending, and only then does the dial stop waiting. The dial
/// side is driven by `mark_late_for_tests` — the same `mark_late` a timed-out dial performs
/// — because `wait` itself always collects a pending miss first.
#[tokio::test(start_paused = true)]
async fn late_after_pause_expiry_starts_the_retry_immediately() {
    let mut fix = retry_fixture(vec![miss(), found()]);
    expect_start(&mut fix.started).await;
    // The first walk completes as a miss at t=0 while `late` is still false: the miss is
    // stored for the dial and the task parks in its five-second pause.
    release_gate(&mut fix.gates, 0, "release the first walk");
    // No retry starts before the pause ends, and no `late=yes` line is emitted while
    // the dial has not given up.
    assert_no_start(&mut fix.started, Duration::from_secs(2)).await;
    tokio::time::sleep_until(Instant::now() + Duration::from_secs(5)).await;
    assert_no_start(&mut fix.started, Duration::from_secs(2)).await;
    assert!(
        fix.lookup.taken_lines().is_empty(),
        "no late=yes interim line while the dial has not given up"
    );
    // The dial stops waiting only after the pause has elapsed: the pending miss is
    // retracted, reported `late=yes`, and the second walk starts immediately (at the
    // current instant, not at the sixty-second deadline).
    fix.lookup.mark_late_for_tests();
    expect_start(&mut fix.started).await;
    {
        let walks = lock(&fix.walks);
        assert_eq!(walks.started, 2, "the late mark starts the second walk");
        assert_eq!(
            walks.starts[1] - walks.starts[0],
            Duration::from_secs(9),
            "the second walk starts immediately after the late mark"
        );
    }
    // The second walk finds the late publication; the dial then collects it and the
    // task exits, so no orphan task survives the case.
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
    assert_eq!(
        fix.lookup.taken_lines(),
        vec![
            "shaar-client: record lookup outcome=failed:policy:CacheMiss \
             record=0 late=yes elapsed_ms=0",
            "shaar-client: record lookup outcome=found record=1 late=yes elapsed_ms=9000",
        ],
        "one late=yes line for the retracted pending miss and one for the found walk",
    );
}

/// LOOKUP-RETRY-1i: a `wait` future genuinely dropped mid-walk (timeout cancellation, not a
/// normal return) is not collected: the lookup is marked abandoned, the completed miss is
/// retried after the pause, the retry finds the record, and the task is joined. Counter-
/// factual: without the drop guard the miss parks uncollected until the deadline.
#[tokio::test(start_paused = true)]
async fn a_dropped_wait_marks_the_lookup_abandoned_and_retries() {
    let mut fix = retry_fixture(vec![miss(), found()]);
    expect_start(&mut fix.started).await;
    // The walk is still gated; the dial's budget is cut while its wait is parked there. The
    // pinned wait lives only inside the block below, so its cancellation genuinely drops the
    // wait future — and fires its drop guard — at the closing brace.
    let begin = Instant::now();
    {
        let mut wait = std::pin::pin!(fix.lookup.wait(begin + Duration::from_secs(30)));
        tokio::time::timeout(Duration::from_secs(1), &mut wait)
            .await
            .expect_err("the bounded wait is cancelled, not completed");
    }
    release_gate(&mut fix.gates, 0, "release the first walk");
    expect_start(&mut fix.started).await;
    {
        let walks = lock(&fix.walks);
        assert_eq!(walks.started, 2, "the cancelled dial's miss is retried");
        assert!(
            walks.starts[1] - walks.starts[0] >= Duration::from_secs(5),
            "the retry starts only after the five-second pause"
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
    assert!(answer.1.is_ok(), "the retry found the record");
    tokio::time::timeout(SETTLE, fix.lookup.finish())
        .await
        .expect("the lookup task exits after the found walk");
    assert_eq!(lock(&fix.walks).started, 2, "no third walk");
    let lines = fix.lookup.taken_lines();
    assert_eq!(lines.len(), 2, "one line per completed walk");
    assert!(
        lines[0].contains("outcome=failed:policy:CacheMiss record=0 late=yes"),
        "the abandoned walk is reported late, got {lines:?}"
    );
    assert!(
        lines[1].contains("outcome=found record=1 late=yes"),
        "the retry's found walk is reported late too, got {lines:?}"
    );
}

/// LOOKUP-RETRY-1j: a task that commits its answer and exits can never be reported by
/// `wait` as empty. The case parks a `wait` at the test-only seam between the answer read
/// and the finished read of the atomic check, commits the terminal answer (handshake), and
/// only then resumes the wait: the resumed pass re-reads the answer under the same lock.
/// Counterfactual: a check that reads `is_finished` after a stale empty answer read returns
/// `None` here, losing the committed record and its line — the collection assertion fails.
#[tokio::test(start_paused = true)]
async fn a_committed_answer_is_collected_even_when_the_task_exits() {
    // One gated closed-error walk; `settled` fires when the work future has returned, and
    // the task's synchronous continuation commits the answer, reports the line and exits
    // before the test is polled again (single-threaded paused runtime). The channels ride
    // in cells because the work factory is a shared `Fn`.
    let (gate_tx, gate) = oneshot::channel();
    let (settled_tx, settled) = oneshot::channel();
    let gate_cell = Arc::new(Mutex::new(Some(gate)));
    let settled_cell = Arc::new(Mutex::new(Some(settled_tx)));
    let (arrived, arrived_rx) = oneshot::channel();
    let (resume, parked) = oneshot::channel();
    let (_status, status_rx) = watch::channel(Status::Pending);
    let mut lookup = HeldLookup::<Vec<SocketAddr>>::spawn_retrying(
        move |_| {
            let gate = gate_cell.lock().expect("gate cell").take();
            let settled_tx = settled_cell.lock().expect("settled cell").take();
            async move {
                if let Some(gate) = gate {
                    let _ = gate.await;
                }
                if let Some(settled_tx) = settled_tx {
                    let _ = settled_tx.send(());
                }
                Err::<Vec<SocketAddr>, _>(RuntimeError::Closed)
            }
        },
        |answer| lookup_outcome(0, answer.as_ref().err()),
        status_rx,
    );
    lookup.arm_wait_seam(arrived, parked);
    // The dial is already late, so the closed walk's terminal settle stores the answer,
    // reports the one line and exits the task — while `wait` is parked at the seam.
    lookup.mark_late_for_tests();
    {
        let mut wait = std::pin::pin!(lookup.wait(Instant::now() + Duration::from_secs(50)));
        tokio::select! {
            result = &mut wait => panic!("wait must park at the seam first, got {result:?}"),
            arrived = tokio::time::timeout(Duration::from_secs(10), arrived_rx) => {
                arrived.expect("the wait reaches the seam inside the bound").expect("arrival");
            }
        }
        gate_tx.send(()).expect("release the walk");
        // Handshake, not a sleep: by the time `settled` is observed, the task has committed
        // its answer and exited while `wait` is still parked at the seam.
        tokio::time::timeout(Duration::from_secs(10), settled)
            .await
            .expect("the walk settles inside the bound")
            .expect("settle signal");
        resume.send(()).expect("resume the parked wait");
        let answer = tokio::time::timeout(Duration::from_secs(10), &mut wait)
            .await
            .expect("the resumed wait settles")
            .expect("the committed answer is collected, never reported as empty");
        assert!(
            matches!(answer.1, Err(RuntimeError::Closed)),
            "the committed terminal answer is collected"
        );
    }
    // The wait future dropped with its block: the settling task reported the line exactly
    // once and the collection stayed silent (no duplicate line).
    assert_eq!(
        lookup.taken_lines().len(),
        1,
        "one line for the settled walk, none duplicated by the collection"
    );
    tokio::time::timeout(Duration::from_secs(10), lookup.finish())
        .await
        .expect("the task has already exited");
}

/// LOOKUP-RETRY-1k: the sixty-second cutoff is enforced at the actual resolver operation: a
/// walk starts at 59 s, its passed per-walk deadline is exactly the absolute 60 s deadline
/// (not a fresh 30 s bound), it is cut at 60 s without completing, and nothing continues.
/// Counterfactual: with a fresh per-walk deadline the walk runs to 89 s — these fail.
#[tokio::test(start_paused = true)]
async fn a_walk_started_at_59s_is_cut_at_the_60s_deadline() {
    let mut fix = retry_fixture(vec![miss(), miss(), miss()]);
    first_dial_gives_up(&mut fix).await;
    // Walk 1 is held gated until t=24 (inside its own 30 s walk cutoff), so its miss puts
    // walk 2 at t=29; walk 2 is held until t=54 (inside its 59 s cutoff), so the pause puts
    // walk 3 at t=59, one second before the absolute deadline.
    tokio::time::sleep_until(Instant::now() + Duration::from_secs(23)).await;
    release_gate(&mut fix.gates, 0, "release the first walk");
    expect_start(&mut fix.started).await;
    tokio::time::sleep_until(Instant::now() + Duration::from_secs(25)).await;
    release_gate(&mut fix.gates, 1, "release the second walk");
    expect_start(&mut fix.started).await;
    {
        let walks = lock(&fix.walks);
        assert_eq!(walks.started, 3, "the third walk starts at 59 s");
        let span = walks.starts[2] - walks.starts[0];
        assert!(
            span >= Duration::from_secs(59) && span < Duration::from_secs(60),
            "the last walk starts at 59 s, got {span:?}"
        );
        assert_eq!(
            walks.deadlines[2] - walks.starts[0],
            Duration::from_secs(60),
            "the walk's own cutoff is the absolute 60 s deadline, not a fresh bound"
        );
    }
    // Held gated past the cutoff: the walk is cut at 60 s and nothing continues.
    tokio::time::timeout(Duration::from_secs(10), fix.lookup.finish())
        .await
        .expect("the lookup task exits at the cutoff");
    {
        let walks = lock(&fix.walks);
        assert_eq!(walks.started, 3, "no walk starts past the cutoff");
        assert_eq!(
            walks.completed, 2,
            "the 59 s walk was cut at 60 s, never completed"
        );
        assert_eq!(walks.most_active, 1, "the walks never overlapped");
    }
    assert_no_start(&mut fix.started, Duration::from_secs(30)).await;
    assert_eq!(lock(&fix.walks).started, 3, "still nothing past the cutoff");
}
