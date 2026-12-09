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

use super::held_lookup::HeldLookup;
use crate::native_discovery::runtime::owner::RuntimeError;
use crate::startup::resources::Status;
use crate::startup::resources::lookup_outcome;

/// One scripted walk outcome, in the order the walks are started.
type Script = Vec<Result<Vec<SocketAddr>, RuntimeError>>;

/// The typed cache miss of the product, fed through the real enum constructor.
fn miss() -> Result<Vec<SocketAddr>, RuntimeError> {
    Err(RuntimeError::cache_miss_for_tests())
}

/// A found record with one address, so the line reads `record=1`.
fn found() -> Result<Vec<SocketAddr>, RuntimeError> {
    Ok(vec![
        "203.0.113.7:9001".parse::<SocketAddr>().expect("address"),
    ])
}

/// The shared walk harness: counters, per-walk start instants, gates and scripted results.
struct Walks {
    started: usize,
    active: usize,
    most_active: usize,
    starts: Vec<Instant>,
    pending: Vec<(oneshot::Receiver<()>, Result<Vec<SocketAddr>, RuntimeError>)>,
    signal: mpsc::Sender<()>,
}

impl Walks {
    /// Begins one walk: counts it, records its start, signals the test, takes its script.
    fn begin(&mut self) -> (oneshot::Receiver<()>, Result<Vec<SocketAddr>, RuntimeError>) {
        self.started += 1;
        self.active += 1;
        self.most_active = self.most_active.max(self.active);
        self.starts.push(Instant::now());
        self.signal.try_send(()).expect("the start fits the bound");
        self.pending.remove(0)
    }

    /// Ends one walk, so an overlap between two walks raises `most_active` above one.
    fn end(&mut self) {
        self.active -= 1;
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
    gates: Vec<oneshot::Sender<()>>,
    _status: watch::Sender<Status>,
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
        gates.push(gate);
        pending.push((wait, result));
    }
    let walks = Arc::new(Mutex::new(Walks {
        started: 0,
        active: 0,
        most_active: 0,
        starts: Vec::new(),
        pending,
        signal,
    }));
    let (_status, status_rx) = watch::channel(Status::Pending);
    let harness = Arc::clone(&walks);
    let lookup = HeldLookup::spawn_retrying(
        move || {
            let harness = Arc::clone(&harness);
            async move {
                let (gate, result) = lock(&harness).begin();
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
    fix.gates[0].send(()).expect("release the first walk");
    expect_start(&mut fix.started).await;
    {
        let walks = lock(&fix.walks);
        assert_eq!(walks.started, 2, "the second walk starts");
        assert!(
            walks.starts[1] - walks.starts[0] >= Duration::from_secs(5),
            "the second walk starts only after the five-second pause"
        );
    }
    fix.gates[1].send(()).expect("release the second walk");
    let answer = tokio::time::timeout(
        Duration::from_secs(10),
        fix.lookup.wait(Instant::now() + Duration::from_secs(30)),
    )
    .await
    .expect("the later dial settles")
    .expect("the later dial receives the record");
    assert!(answer.1.is_ok(), "the later dial collects the found record");
    tokio::time::timeout(Duration::from_secs(10), fix.lookup.finish())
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
///
/// First the absolute sixty-second deadline: the third walk is still gated when the deadline
/// fires, so the attempt is cut and no fourth walk starts although only three of the four
/// allowed walks have run — the deadline, not the four-walk cap, is what stops the retries —
/// and the final dial collects the deadline result.
///
/// Then the four-walk cap: four misses each finish before the deadline (walks start at 0 s,
/// 6 s, 31 s and 56 s and the last completes at 59 s), so the deadline never fires, exactly
/// four walks run — 1 + `CACHE_MISS_RETRIES` — and no fifth walk starts even as the clock
/// runs far past sixty seconds; the final dial collects the typed cache miss.
#[tokio::test(start_paused = true)]
async fn cache_miss_retry_budget_is_bounded() {
    // Boundary one: the absolute deadline cuts an in-flight walk at three of four.
    {
        let mut fix = retry_fixture(vec![miss(), miss(), miss()]);
        first_dial_gives_up(&mut fix).await;
        // Walk 1 ends as a miss one virtual second in; walk 2 runs at 6 s and walk 3 starts
        // at 31 s and is then held gated past the absolute deadline at 60 s.
        fix.gates[0].send(()).expect("release the first walk");
        expect_start(&mut fix.started).await;
        tokio::time::sleep_until(Instant::now() + Duration::from_secs(20)).await;
        fix.gates[1].send(()).expect("release the second walk");
        expect_start(&mut fix.started).await;
        tokio::time::sleep_until(Instant::now() + Duration::from_secs(40)).await;
        tokio::time::timeout(Duration::from_secs(10), fix.lookup.finish())
            .await
            .expect("the lookup task exits at the absolute deadline");
        {
            let walks = lock(&fix.walks);
            assert_eq!(
                walks.started, 3,
                "the absolute deadline stops a fourth walk at three of four"
            );
            assert_eq!(
                walks.starts[1] - walks.starts[0],
                Duration::from_secs(6),
                "the second walk starts after the five-second pause at 6 s"
            );
            assert_eq!(
                walks.starts[2] - walks.starts[0],
                Duration::from_secs(31),
                "the third walk starts five seconds after the second at 31 s"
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
        // Walk 1 misses at 1 s, walk 2 runs at 6 s and misses at 26 s, walk 3 runs at 31 s
        // and misses at 51 s, walk 4 runs at 56 s and misses at 59 s — still inside 60 s.
        fix.gates[0].send(()).expect("release the first walk");
        expect_start(&mut fix.started).await;
        tokio::time::sleep_until(Instant::now() + Duration::from_secs(20)).await;
        fix.gates[1].send(()).expect("release the second walk");
        expect_start(&mut fix.started).await;
        tokio::time::sleep_until(Instant::now() + Duration::from_secs(20)).await;
        fix.gates[2].send(()).expect("release the third walk");
        expect_start(&mut fix.started).await;
        tokio::time::sleep_until(Instant::now() + Duration::from_secs(3)).await;
        fix.gates[3].send(()).expect("release the fourth walk");
        tokio::time::timeout(Duration::from_secs(10), fix.lookup.finish())
            .await
            .expect("the lookup task exits after the fourth walk");
        {
            let walks = lock(&fix.walks);
            assert_eq!(
                walks.started, 4,
                "exactly 1 + CACHE_MISS_RETRIES walks start, no fifth"
            );
            assert_eq!(
                walks.starts[1] - walks.starts[0],
                Duration::from_secs(6),
                "the second walk starts at 6 s, one pause after the first miss"
            );
            assert_eq!(
                walks.starts[2] - walks.starts[0],
                Duration::from_secs(31),
                "the third walk starts at 31 s, one pause after the second miss"
            );
            assert_eq!(
                walks.starts[3] - walks.starts[0],
                Duration::from_secs(56),
                "the fourth walk starts at 56 s, one pause after the third miss"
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
            answer.1.is_err() && answer.1.as_ref().expect_err("a miss").is_cache_miss(),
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
    fix.gates[0].send(()).expect("release the first walk");
    // Wait for proof the first walk's line is out before aborting, so the case can never
    // abort before the report it asserts on was emitted.
    tokio::time::timeout(Duration::from_secs(10), fix.lookup.first_line())
        .await
        .expect("the first walk's line is emitted");
    // The miss is reported and the task parks in the retry pause; abort it there.
    tokio::time::timeout(Duration::from_secs(10), fix.lookup.abort_and_wait())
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
    fix.gates[0].send(()).expect("release the first walk");
    tokio::time::timeout(Duration::from_secs(10), fix.lookup.finish())
        .await
        .expect("the lookup task exits after the closed error");
    assert_eq!(lock(&fix.walks).started, 1, "a non-miss is never retried");
    assert_no_start(&mut fix.started, Duration::from_secs(30)).await;
    let answer = tokio::time::timeout(
        Duration::from_secs(10),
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
/// waiting dial, with no retry.
#[tokio::test(start_paused = true)]
async fn a_found_record_is_not_retried() {
    let mut fix = retry_fixture(vec![found()]);
    expect_start(&mut fix.started).await;
    fix.gates[0].send(()).expect("release the first walk");
    let answer = tokio::time::timeout(
        Duration::from_secs(10),
        fix.lookup.wait(Instant::now() + Duration::from_secs(30)),
    )
    .await
    .expect("the waiting dial settles")
    .expect("the waiting dial collects the record");
    assert!(answer.1.is_ok(), "the waiting dial collects the record");
    tokio::time::timeout(Duration::from_secs(10), fix.lookup.finish())
        .await
        .expect("the lookup task exits after the found walk");
    assert_eq!(
        lock(&fix.walks).started,
        1,
        "a found record is never retried"
    );
    assert_no_start(&mut fix.started, Duration::from_secs(30)).await;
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
    fix.gates[0].send(()).expect("release the first walk");
    expect_start(&mut fix.started).await;
    fix.gates[1].send(()).expect("release the second walk");
    expect_start(&mut fix.started).await;
    fix.gates[2].send(()).expect("release the third walk");
    tokio::time::timeout(Duration::from_secs(10), fix.lookup.finish())
        .await
        .expect("the lookup task exits after the found walk");
    let walks = lock(&fix.walks);
    assert_eq!(walks.started, 3, "miss, miss, found — three walks");
    assert_eq!(walks.most_active, 1, "the walks never overlapped");
}

/// LOOKUP-RETRY-1h: a late mark racing the absolute deadline starts no retry. The miss
/// completes while the dial has not given up, the per-miss pause elapses (`pause_elapsed`),
/// and the dial's `mark_late` lands just before the sixty-second deadline. Because the
/// pause-side `select!` is biased, the ready `seen.changed` arm would otherwise beat the
/// ready deadline sleep and start another walk at or past the deadline: the lookup must
/// instead exit with the stored miss intact — no retraction, no fabricated line, no walk —
/// and a later dial collects that stored miss (reporting its one `late=yes` line itself,
/// with the miss's own `took` from the original start — the walk completed at t=0, so
/// `elapsed_ms=0`).
#[tokio::test(start_paused = true)]
async fn late_mark_racing_the_absolute_deadline_starts_no_retry() {
    let mut fix = retry_fixture(vec![miss()]);
    expect_start(&mut fix.started).await;
    // The first walk completes as a miss at t=0 while `late` is false: the miss is
    // stored for the dial and the task parks in its five-second pause.
    fix.gates[0].send(()).expect("release the first walk");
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
        Duration::from_secs(10),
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
/// the retry immediately — the retry is not suppressed until the absolute deadline.
///
/// The first walk completes as a typed cache miss while the dial has not given up
/// (`late` stays false and a dial's budget may still run past the pause), the pause
/// expires with the miss still pending, and only then does the dial stop waiting. The
/// lookup must retract and report the pending miss and start the second walk at once.
/// The dial side is driven by `mark_late_for_tests` — the same `mark_late` a timed-out
/// dial performs — because `wait` itself always collects a pending miss first, so this
/// is the deterministic way to reach a dial that gave up after the pause.
#[tokio::test(start_paused = true)]
async fn late_after_pause_expiry_starts_the_retry_immediately() {
    let mut fix = retry_fixture(vec![miss(), found()]);
    expect_start(&mut fix.started).await;
    // The first walk completes as a miss at t=0 while `late` is still false: the miss is
    // stored for the dial and the task parks in its five-second pause.
    fix.gates[0].send(()).expect("release the first walk");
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
            "the second walk starts immediately after the late mark, one pause after the first"
        );
    }
    // The second walk finds the late publication; the dial then collects it and the
    // task exits, so no orphan task survives the case.
    fix.gates[1].send(()).expect("release the second walk");
    let answer = tokio::time::timeout(
        Duration::from_secs(10),
        fix.lookup.wait(Instant::now() + Duration::from_secs(30)),
    )
    .await
    .expect("the later dial settles")
    .expect("the later dial receives the record");
    assert!(answer.1.is_ok(), "the later dial collects the found record");
    tokio::time::timeout(Duration::from_secs(10), fix.lookup.finish())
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
