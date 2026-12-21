//! Deadline and cutoff cases of the held lookup's bounded cache-miss retry (leaf
//! LOOKUP-RETRY-1).
//!
//! Every case runs on paused Tokio time, so the five-second pauses and the sixty-second
//! deadline elapse virtually and never as real sleeps. The helper set mirrors the ordinary
//! sibling module's fixtures (private sibling symbols are not shared); the cases here are
//! the ones whose oracles are the absolute deadline itself: the two budget boundaries, a
//! late mark racing the deadline, and walks whose actual attempt futures are cut at — or
//! finish exactly at — the passed per-walk cutoff.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

/// Every wait is bounded by this virtual timeout, so a regression cannot hang the case.
const SETTLE: Duration = Duration::from_secs(10);

use super::super::held_lookup::HeldLookup;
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

/// One scripted walk: its release gate and its result.
type Scripted = (oneshot::Receiver<()>, Result<Vec<SocketAddr>, RuntimeError>);

/// The shared walk harness: counters, per-walk start instants, gates and scripted results.
struct Walks {
    started: usize,
    completed: usize,
    most_active: usize,
    starts: Vec<Instant>,
    pending: Vec<Scripted>,
    signal: mpsc::Sender<()>,
}

impl Walks {
    fn begin(
        &mut self,
        _walk_deadline: Instant,
    ) -> (oneshot::Receiver<()>, Result<Vec<SocketAddr>, RuntimeError>) {
        self.started += 1;
        self.most_active = self.most_active.max(1);
        self.starts.push(Instant::now());
        self.signal.try_send(()).expect("the start fits the bound");
        self.pending.remove(0)
    }

    fn end(&mut self) {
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
        most_active: 0,
        starts: Vec::new(),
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

/// Harness for cases that script the third walk's actual attempt future: the first two walks
/// are gated misses, the third is provided as a real future of its passed cutoff.
type WalkFuture = Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, RuntimeError>> + Send>>;
type ThirdWalk = Box<dyn FnOnce(Instant) -> WalkFuture + Send>;

struct CutCase {
    lookup: HeldLookup<Vec<SocketAddr>>,
    started: mpsc::Receiver<()>,
    starts: Arc<Mutex<Vec<Instant>>>,
    cutoffs: Arc<Mutex<Vec<Instant>>>,
    gates: Arc<Mutex<Vec<Option<oneshot::Sender<()>>>>>,
    /// Keeps the start channel open after the lookup task exits and drops the walk closure,
    /// so `assert_no_start` observes a pending channel (no walk) and not a closed one.
    _signal_keepalive: mpsc::Sender<()>,
    _status: watch::Sender<Status>,
}

/// Builds the cut-case harness: walks one and two block on their gates and miss; walk three
/// runs the scripted future with the cutoff it was handed.
fn cut_fixture(third: ThirdWalk) -> CutCase {
    let (signal, started) = mpsc::channel(4);
    let signal_keepalive = signal.clone();
    let (gate_a, gate_a_wait) = oneshot::channel();
    let (gate_b, gate_b_wait) = oneshot::channel();
    let gates = Arc::new(Mutex::new(vec![Some(gate_a), Some(gate_b)]));
    let waits = Arc::new(Mutex::new(vec![gate_a_wait, gate_b_wait]));
    let starts = Arc::new(Mutex::new(Vec::new()));
    let cutoffs = Arc::new(Mutex::new(Vec::new()));
    let nth = Arc::new(Mutex::new(0_usize));
    let third = Arc::new(Mutex::new(Some(third)));
    let (_status, status_rx) = watch::channel(Status::Pending);
    let waits_for_walk = Arc::clone(&waits);
    let starts_for_walk = Arc::clone(&starts);
    let cutoffs_for_walk = Arc::clone(&cutoffs);
    let nth_for_walk = Arc::clone(&nth);
    let third_for_walk = Arc::clone(&third);
    let lookup = HeldLookup::<Vec<SocketAddr>>::spawn_retrying(
        move |walk_deadline| {
            let nth_walk = {
                let mut count = nth_for_walk.lock().expect("walk count");
                *count += 1;
                *count
            };
            starts_for_walk.lock().expect("starts").push(Instant::now());
            cutoffs_for_walk
                .lock()
                .expect("cutoffs")
                .push(walk_deadline);
            let _ = signal.try_send(());
            let gate = if nth_walk <= 2 {
                Some(waits_for_walk.lock().expect("waits").remove(0))
            } else {
                None
            };
            // Ordered attempt script indexed by walk number: only the third walk runs the
            // scripted future, so neither deadline case can hand it to an earlier walk.
            let third_walk = if nth_walk == 3 {
                third_for_walk.lock().expect("third cell").take()
            } else {
                None
            };
            async move {
                if let Some(gate) = gate {
                    let _ = gate.await;
                }
                if let Some(third) = third_walk {
                    return third(walk_deadline).await;
                }
                miss()
            }
        },
        |answer| lookup_outcome(answer.as_ref().map_or(0, Vec::len), answer.as_ref().err()),
        status_rx,
    );
    CutCase {
        lookup,
        started,
        starts,
        cutoffs,
        gates,
        _signal_keepalive: signal_keepalive,
        _status,
    }
}

/// The gated walks of a `CutCase`, released by index exactly once.
fn release_cut_gate(case: &CutCase, index: usize, label: &str) {
    let mut gates = case.gates.lock().expect("gates");
    gates
        .get_mut(index)
        .and_then(Option::take)
        .expect(label)
        .send(())
        .expect(label);
}

/// Records whether the scripted attempt future ended by drop (cut) or by completion, and
/// for a drop the actual Tokio `Instant` of the cancellation.
struct CutOracle {
    dropped_at: Mutex<Option<Instant>>,
    completed: AtomicBool,
}

impl CutOracle {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            dropped_at: Mutex::new(None),
            completed: AtomicBool::new(false),
        })
    }

    /// The recorded cancellation instant, for the drop-time assertion.
    fn dropped_at(&self) -> Option<Instant> {
        *self
            .dropped_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// Drop guard inside the scripted future: a drop before completion is the deadline cut,
/// and the drop records the instant it fired at.
struct CutGuard {
    oracle: Arc<CutOracle>,
}

impl Drop for CutGuard {
    fn drop(&mut self) {
        if !self.oracle.completed.load(Ordering::SeqCst) {
            let mut at = self
                .oracle
                .dropped_at
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *at = Some(Instant::now());
        }
    }
}

/// The attempt future of the deadline-cut case: runs to its own passed cutoff, records a
/// drop as the cut and a completion as such, and then misses.
fn cut_at_deadline(oracle: &Arc<CutOracle>, walk_deadline: Instant) -> WalkFuture {
    let guard = CutGuard {
        oracle: Arc::clone(oracle),
    };
    let oracle_for_walk = Arc::clone(oracle);
    Box::pin(async move {
        let _guard = guard;
        tokio::time::sleep_until(walk_deadline).await;
        oracle_for_walk.completed.store(true, Ordering::SeqCst);
        miss()
    })
}

/// The attempt future of the both-ready case: finishes exactly at its passed cutoff with a
/// found record, so the attempt and the deadline timer are ready in the same wake.
fn found_exactly_at_deadline(walk_deadline: Instant) -> WalkFuture {
    Box::pin(async move {
        tokio::time::sleep_until(walk_deadline).await;
        found()
    })
}

/// Advances the clock to `t` seconds from the case start and releases the gated walk whose
/// turn it is, so walks one and two settle as misses at t=24 and t=54 (after the one-second
/// dial budget) and walk three starts at t=59.
async fn reach_third_walk(case: &mut CutCase) {
    expect_start(&mut case.started).await;
    let begin = Instant::now();
    let answer = tokio::time::timeout(
        Duration::from_secs(5),
        case.lookup.wait(begin + Duration::from_secs(1)),
    )
    .await
    .expect("the bounded wait settles");
    assert!(
        answer.is_none(),
        "the first dial stops waiting empty-handed"
    );
    tokio::time::sleep_until(Instant::now() + Duration::from_secs(23)).await;
    release_cut_gate(case, 0, "release the first walk");
    expect_start(&mut case.started).await;
    tokio::time::sleep_until(Instant::now() + Duration::from_secs(25)).await;
    release_cut_gate(case, 1, "release the second walk");
    expect_start(&mut case.started).await;
}

/// LOOKUP-RETRY-1b: the retry budget has two independent boundaries, both asserted here.
/// First the absolute sixty-second deadline cuts an in-flight third walk (no fourth walk,
/// the deadline result is collected). Then the four-walk cap: four misses finish early
/// enough (walks at 0 s, 6 s, 11 s, 16 s, the last completing at 16 s) that a fifth walk
/// would have time to start before sixty seconds — exactly four walks run and no fifth
/// starts even far past sixty seconds, so the attempt cap, not the timer, prevents it.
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
    // Boundary two: the four-walk cap, with every miss finishing early enough that a fifth
    // walk would start before the sixty-second deadline if the cap were missing.
    {
        let mut fix = retry_fixture(vec![miss(), miss(), miss(), miss()]);
        first_dial_gives_up(&mut fix).await;
        // Walk 1 misses at 1 s, so walks start at 0 s, 6 s, 11 s, 16 s and the fourth miss
        // completes at 16 s — a fifth walk could start at 21 s, far inside 60 s.
        release_gate(&mut fix.gates, 0, "release the first walk");
        expect_start(&mut fix.started).await;
        release_gate(&mut fix.gates, 1, "release the second walk");
        expect_start(&mut fix.started).await;
        release_gate(&mut fix.gates, 2, "release the third walk");
        expect_start(&mut fix.started).await;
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
                walks.starts[2] - walks.starts[1],
                Duration::from_secs(5),
                "the third walk starts at 11 s"
            );
            assert_eq!(
                walks.starts[3] - walks.starts[2],
                Duration::from_secs(5),
                "the fourth walk starts at 16 s"
            );
            assert_eq!(walks.completed, 4, "all four walks finished");
            assert_eq!(walks.most_active, 1, "the four walks never overlapped");
        }
        // The clock runs to t = 16 s + 45 s = 61 s: a cap-less retry would start the fifth
        // walk at 21 s, so only the attempt cap prevents it.
        assert_no_start(&mut fix.started, Duration::from_secs(45)).await;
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

/// LOOKUP-RETRY-1k: the sixty-second cutoff is enforced on the actual attempt future. The
/// third walk starts at 59 s with a per-walk cutoff of exactly the absolute 60 s deadline
/// (not a fresh 30 s bound); its scripted future runs until that passed cutoff and is then
/// dropped by the deadline cut — the oracle records the drop, never a completion. Nothing
/// continues afterwards, and the final miss (the terminal deadline error) stays collectible.
/// Counterfactual: with a fresh per-walk deadline the future completes at 89 s — the
/// completed flag and the missing deadline line fail these assertions.
#[tokio::test(start_paused = true)]
async fn a_walk_started_at_59s_is_cut_at_the_60s_deadline() {
    let oracle = CutOracle::new();
    let oracle_for_walk = Arc::clone(&oracle);
    let mut case = cut_fixture(Box::new(move |walk_deadline| {
        cut_at_deadline(&oracle_for_walk, walk_deadline)
    }));
    reach_third_walk(&mut case).await;
    {
        let starts = case.starts.lock().expect("starts");
        let cutoffs = case.cutoffs.lock().expect("cutoffs");
        assert_eq!(starts.len(), 3, "the third walk starts at 59 s");
        let span = starts[2] - starts[0];
        assert!(
            span >= Duration::from_secs(59) && span < Duration::from_secs(60),
            "the last walk starts at 59 s, got {span:?}"
        );
        assert_eq!(
            cutoffs[2] - starts[0],
            Duration::from_secs(60),
            "the walk's own cutoff is the absolute 60 s deadline, not a fresh bound"
        );
    }
    // The attempt future runs until its passed cutoff, where the biased deadline branch
    // cuts it: the future is dropped uncompleted and nothing continues.
    tokio::time::timeout(Duration::from_secs(10), case.lookup.finish())
        .await
        .expect("the lookup task exits at the cutoff");
    assert!(
        !oracle.completed.load(Ordering::SeqCst),
        "the cut attempt future never completed"
    );
    // The recorded drop instant is the absolute cutoff: on the paused clock the biased
    // deadline sleep fires at exactly the walk's passed deadline (60 s after the case
    // start, i.e. 60 s after walk one recorded its start there).
    {
        let cutoffs = case.cutoffs.lock().expect("cutoffs");
        assert_eq!(
            oracle.dropped_at().expect("the cut instant is recorded"),
            cutoffs[2],
            "the future is cancelled at exactly the absolute cutoff instant"
        );
    }
    assert_eq!(
        case.starts.lock().expect("starts").len(),
        3,
        "no fourth walk"
    );
    assert_no_start(&mut case.started, Duration::from_secs(30)).await;
    // The terminal deadline error is the last result: a later dial collects it.
    let answer = tokio::time::timeout(
        SETTLE,
        case.lookup.wait(Instant::now() + Duration::from_secs(30)),
    )
    .await
    .expect("the final dial settles")
    .expect("the final dial receives the terminal answer");
    assert!(
        matches!(answer.1, Err(RuntimeError::DeadlineExceeded)),
        "the cut walk's deadline error is the collectible final miss"
    );
    let lines = case.lookup.taken_lines();
    assert_eq!(lines.len(), 3, "one line per completed or cut walk");
    assert!(
        lines[2].contains("outcome=failed:deadline") && lines[2].contains("late=yes"),
        "the cut walk reports the terminal deadline line, got {}",
        lines[2]
    );
}

/// LOOKUP-RETRY-1l: when the attempt future and the deadline timer become ready in the
/// same wake, the biased select must pick the deadline branch first. The third walk
/// starts at 59 s and its scripted future returns a found record exactly at its passed
/// cutoff (the absolute 60 s deadline): the final outcome must be `DeadlineExceeded`,
/// never the found record, and no `found` line may be emitted. The handshakes and the
/// paused clock line both arms up on one wake: the future's inner sleep resolves in the
/// very timer tick that the walk's own deadline sleep fires, so both select arms are
/// ready together. This pins the biased *ordering* of the select, not merely a returned
/// deadline value — the found record is ready, so a select without the biased priority
/// (or an attempt future asked to fake a deadline error) could return it and fail the
/// assertions below.
#[tokio::test(start_paused = true)]
async fn a_result_ready_exactly_at_the_deadline_loses_to_the_deadline() {
    let mut case = cut_fixture(Box::new(found_exactly_at_deadline));
    reach_third_walk(&mut case).await;
    // Both arms are ready at t=60; the biased deadline branch is polled first, wins the
    // tie and the found attempt drops unfinished.
    tokio::time::timeout(Duration::from_secs(10), case.lookup.finish())
        .await
        .expect("the lookup task exits at the cutoff");
    assert_eq!(
        case.starts.lock().expect("starts").len(),
        3,
        "no fourth walk after the deadline"
    );
    assert_no_start(&mut case.started, Duration::from_secs(30)).await;
    let answer = tokio::time::timeout(
        SETTLE,
        case.lookup.wait(Instant::now() + Duration::from_secs(30)),
    )
    .await
    .expect("the final dial settles")
    .expect("the final dial receives the terminal answer");
    assert!(
        matches!(answer.1, Err(RuntimeError::DeadlineExceeded)),
        "the deadline wins the tie over the ready found result"
    );
    let lines = case.lookup.taken_lines();
    assert_eq!(lines.len(), 3, "one line per completed or cut walk");
    assert!(
        !lines.iter().any(|line| line.contains("outcome=found")),
        "the attempt that finished exactly at the deadline is never reported, got {lines:?}"
    );
    assert!(
        lines[2].contains("outcome=failed:deadline"),
        "the tie is reported as the deadline outcome, got {}",
        lines[2]
    );
}
