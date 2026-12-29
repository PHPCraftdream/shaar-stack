//! Regression cases for the held lookup's bounded cache-miss retry (leaf LOOKUP-RETRY-1).
//!
//! Every case runs on paused Tokio time, so the five-second pauses and the sixty-second
//! deadline elapse virtually and never as real sleeps. Each walk is gated by a handshake and
//! returns a scripted result, and the walk counters are the counterfactual oracles: a
//! regression that retries the wrong outcome, starts walks outside the budget, overlaps two
//! walks, or walks past the absolute deadline makes an assertion fail. The deadline and
//! cutoff cases live in the sibling `held_lookup_retry_deadline_tests` module.

use std::net::SocketAddr;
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
    active: usize,
    most_active: usize,
    starts: Vec<Instant>,
    pending: Vec<Scripted>,
    signal: mpsc::Sender<()>,
}

impl Walks {
    /// Begins one walk: counts it, records its start, signals the test, takes its script.
    fn begin(
        &mut self,
        _walk_deadline: Instant,
    ) -> (oneshot::Receiver<()>, Result<Vec<SocketAddr>, RuntimeError>) {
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
        active: 0,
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

/// Polls a pinned `wait` future exactly once and asserts it stays pending: the production
/// `WaitGuard` is only constructed on the first poll, so a drop of a never-polled future
/// marks nothing — this helper is what makes a later drop a genuine cancellation of a
/// live dial wait rather than a no-op.
async fn poll_wait_once(wait: &mut std::pin::Pin<&mut impl std::future::Future>) {
    let mut polls = 0_usize;
    let pending = std::future::poll_fn(|cx| {
        polls += 1;
        assert_eq!(polls, 1, "the wait is polled exactly once");
        std::task::Poll::Ready(matches!(wait.as_mut().poll(cx), std::task::Poll::Pending))
    })
    .await;
    assert!(pending, "the wait stays pending on its first poll");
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
        vec![
            "shaar-client: record lookup outcome=failed:closed record=0 late=yes \
             elapsed_ms=1000",
        ],
        "one line for the one walk",
    );
}

#[tokio::test(start_paused = true)]
async fn clock_rejections_report_one_lookup_line() {
    for (reason, class) in [
        (RecordError::TooFarFuture, "record-ahead"),
        (RecordError::TooOld, "record-old"),
    ] {
        let error = RuntimeError::Resolve(ResolveError::Policy(reason));
        let mut fix = retry_fixture(vec![Err(error)]);
        first_dial_gives_up(&mut fix).await;
        release_gate(&mut fix.gates, 0, "release the walk");
        tokio::time::timeout(Duration::from_secs(10), fix.lookup.finish())
            .await
            .expect("lookup finished");
        let lines = fix.lookup.taken_lines();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains(&format!("outcome=failed:{class} record=0 ")));
    }
}

/// LOOKUP-RETRY-1e: a found record ends the lookup on its first walk, reported by the still
/// waiting dial, with no retry. The found walk's answer is stored while still uncollected —
/// proven by the store handshake, so the lookup task is kept alive un-joined — and the
/// clock runs past where a retry pause would end before any collection, so a success that
/// made a retry eligible would start a second walk here. Only then does the dial collect.
#[tokio::test(start_paused = true)]
async fn a_found_record_is_not_retried() {
    let mut fix = retry_fixture(vec![found()]);
    expect_start(&mut fix.started).await;
    release_gate(&mut fix.gates, 0, "release the first walk");
    // The found walk settles while the dial has neither collected nor given up: the
    // handshake proves the record sits stored, uncollected, with the task still alive.
    tokio::time::timeout(SETTLE, fix.lookup.first_stored_answer())
        .await
        .expect("the found answer is stored before any collection");
    assert!(
        fix.lookup.has_task(),
        "the task stays alive while the answer is uncollected"
    );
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
    // Success is terminal: after the dial collected, the task exits and can be joined.
    tokio::time::timeout(SETTLE, fix.lookup.finish())
        .await
        .expect("the lookup task exits after the collection");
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

/// LOOKUP-RETRY-1j: a terminal found answer committed only while a real production retry
/// task and a pending dial `wait` were both live is collected exactly once, and the
/// pending wait's drop exercises the production `WaitGuard` cancellation path instead of
/// direct late marking. The retry task's walk is gated on a one-shot and signals its
/// completion on a channel. The pinned `wait` is genuinely polled once (so its guard
/// exists), stays pending while the found walk is released and its answer is stored for
/// the still-waiting dial, and then drops at the closing brace: the guard marks the
/// lookup abandoned, the task reports the one `late=yes` line and keeps the record
/// stored. A later dial collects it silently. The `wait` borrows `&mut lookup`, so no
/// lookup method runs inside its scope; the handshakes are the gate and the completion
/// channel only. Counterfactual: a case that never polled the wait constructs no guard,
/// so no late mark and no line follow — the `first_line` await fails; a regression that
/// loses the stored answer on the late settle fails the collection assertion, one that
/// reports it twice fails the single-line oracle, one that invents a closed outcome fails
/// the typed record assertion, and one that walks again fails the walk-count oracle.
#[tokio::test(start_paused = true)]
async fn a_found_answer_committed_after_the_dial_gave_up_is_collected_once() {
    let (gate, gate_rx) = oneshot::channel();
    let (done_tx, mut done_rx) = mpsc::channel(1);
    let count = Arc::new(Mutex::new(0_usize));
    let walks = Arc::clone(&count);
    // One gated walk: the receiver sits in a cell so the `Fn` factory can take it out.
    let gate_cell = Arc::new(Mutex::new(Some(gate_rx)));
    let (_status, status_rx) = watch::channel(Status::Pending);
    let mut lookup = HeldLookup::spawn_retrying(
        move |_walk_deadline| {
            let walks = Arc::clone(&walks);
            let gate_cell = Arc::clone(&gate_cell);
            let done_tx = done_tx.clone();
            async move {
                *walks.lock().unwrap_or_else(PoisonError::into_inner) += 1;
                let gate_rx = gate_cell
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                    .expect("one gated walk");
                gate_rx.await.expect("the gated found walk is released");
                done_tx.try_send(()).expect("the completion fits the bound");
                found()
            }
        },
        |answer| lookup_outcome(answer.as_ref().map_or(0, Vec::len), answer.as_ref().err()),
        status_rx,
    );
    // The real `wait` stays pending across the whole scope: its budget is far away, so
    // only an answer or the drop at the closing brace can end it.
    let begin = Instant::now();
    {
        let mut wait = std::pin::pin!(lookup.wait(begin + Duration::from_secs(30)));
        // One genuine poll constructs the production `WaitGuard`; the wait stays pending.
        poll_wait_once(&mut wait).await;
        // Release the gated found walk; the handshake proves the answer committed while
        // the dial was still parked in its pending wait.
        gate.send(()).expect("release the found walk");
        tokio::time::timeout(SETTLE, done_rx.recv())
            .await
            .expect("the work future settles inside the bound")
            .expect("the completion handshake");
    }
    // The pending wait dropped here: the `WaitGuard` marked the lookup abandoned (late),
    // and the committed answer is still unreported — the sink is empty until the task
    // wakes to settle the late mark.
    assert!(
        lookup.taken_lines().is_empty(),
        "the answer committed while the dial was waiting is not yet reported"
    );
    tokio::time::timeout(SETTLE, lookup.first_line())
        .await
        .expect("the task reports the one late line for the abandoned wait");
    tokio::time::timeout(SETTLE, lookup.finish())
        .await
        .expect("the lookup task exits after the found walk");
    assert_eq!(
        *count.lock().unwrap_or_else(PoisonError::into_inner),
        1,
        "a found record is never retried, not even after an abandoned wait"
    );
    // The later dial collects the stored record: the answer was already reported, so the
    // collection is silent — exactly one line in total, never duplicated, never Closed.
    let answer = tokio::time::timeout(
        SETTLE,
        lookup.wait(Instant::now() + Duration::from_secs(30)),
    )
    .await
    .expect("the later dial settles")
    .expect("the stored found answer is collected, never lost");
    assert!(
        answer.1.is_ok(),
        "the collected answer is the record, not Closed"
    );
    assert_eq!(
        *count.lock().unwrap_or_else(PoisonError::into_inner),
        1,
        "still no second walk"
    );
    let lines = lookup.taken_lines();
    assert_eq!(lines.len(), 1, "exactly one line: the task's late report");
    assert!(
        lines[0].contains("outcome=found record=1 late=yes"),
        "the committed found answer is reported late exactly once, got {lines:?}"
    );
}

/// Regression: a dial that gave up between the task's look at the state and its next wait was not
/// noticed, and the stored record was never reported. The task is held in exactly that place.
#[tokio::test(start_paused = true)]
async fn a_dial_given_up_right_after_the_look_still_reports_the_found_record() {
    let mut fix = retry_fixture(vec![found()]);
    let (looked, go_on) = fix.lookup.hold_next_look();
    expect_start(&mut fix.started).await;
    let until = Instant::now() + Duration::from_secs(30);
    {
        let mut wait = std::pin::pin!(fix.lookup.wait(until));
        poll_wait_once(&mut wait).await;
        release_gate(&mut fix.gates, 0, "release the found walk");
        let held = tokio::time::timeout(SETTLE, looked.notified()).await;
        held.expect("the task looks at the stored answer");
    }
    go_on.notify_one();
    let line = tokio::time::timeout(SETTLE, fix.lookup.first_line()).await;
    line.expect("the abandoned success is reported");
    let ended = tokio::time::timeout(SETTLE, fix.lookup.finish()).await;
    ended.expect("a success ends the task");
    let answer = fix.lookup.wait(until).await.expect("still collectible");
    assert!(answer.1.is_ok());
    let lines = fix.lookup.taken_lines();
    assert_eq!(lines.len(), 1, "one line, none by the collection");
    assert!(lines[0].contains("outcome=found record=1 late=yes"));
}

/// LOOKUP-RETRY-1m: a non-miss error that settles while a dial's `wait` is still pending
/// is terminal: the abandoned wait makes the task report the one line and stop — no walk
/// ever follows a terminal non-miss answer. The `wait` is genuinely polled once, so its
/// drop is a real cancellation that marks the lookup late. Counterfactual: a regression
/// that sends a stored non-miss error into the retry loop after the dial's late mark
/// retracts the stored answer and starts a second walk, failing the walk-count oracle and
/// the single-line assertion; a case that never polled the wait constructs no guard, so
/// no late mark follows and the `first_line` await fails.
#[tokio::test(start_paused = true)]
async fn a_non_miss_error_settling_while_the_dial_waits_is_never_retried() {
    let mut fix = retry_fixture(vec![Err(RuntimeError::Closed)]);
    expect_start(&mut fix.started).await;
    let begin = Instant::now();
    {
        let mut wait = std::pin::pin!(fix.lookup.wait(begin + Duration::from_secs(30)));
        // One genuine poll constructs the production `WaitGuard`; the walk is still
        // gated, so the wait stays pending. The wait borrows `&mut fix.lookup`, so no
        // lookup method runs inside this scope.
        poll_wait_once(&mut wait).await;
        release_gate(&mut fix.gates, 0, "release the first walk");
        // Let the error settle and be stored for the still-waiting dial before the drop.
        tokio::time::sleep_until(begin + Duration::from_secs(1)).await;
    }
    // The dropped wait marks the lookup late: the task reports the stored non-miss error
    // once and stops — the stored answer stays for a later dial, and no retry starts.
    tokio::time::timeout(SETTLE, fix.lookup.first_line())
        .await
        .expect("the task reports the one late line for the abandoned wait");
    tokio::time::timeout(SETTLE, fix.lookup.finish())
        .await
        .expect("the lookup task exits after the terminal non-miss answer");
    // The clock runs far past where a retry pause would end: only the terminal status of
    // the non-miss answer prevents a second walk here.
    assert_no_start(&mut fix.started, Duration::from_secs(30)).await;
    assert_eq!(
        lock(&fix.walks).started,
        1,
        "a stored non-miss error is never retried, even after an abandoned wait"
    );
    let answer = tokio::time::timeout(
        SETTLE,
        fix.lookup.wait(Instant::now() + Duration::from_secs(30)),
    )
    .await
    .expect("the later dial settles")
    .expect("the stored non-miss answer is collected, never lost");
    assert!(
        matches!(answer.1, Err(RuntimeError::Closed)),
        "the collected answer is the same non-miss error"
    );
    assert_eq!(lock(&fix.walks).started, 1, "still no second walk");
    let lines = fix.lookup.taken_lines();
    assert_eq!(lines.len(), 1, "exactly one line: the task's late report");
    assert!(
        lines[0].contains("outcome=failed:closed record=0 late=yes"),
        "the terminal non-miss answer is reported late exactly once, got {lines:?}"
    );
}
