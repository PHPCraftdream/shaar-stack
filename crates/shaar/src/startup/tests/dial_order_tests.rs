//! Unit tests for leaf L1 (dial ordering, R1) over the extracted candidate
//! loop that `NativeDialer::dial` drives in production. The `connect` seam is
//! faked with pending (silent) and immediate typed-refusal futures under
//! paused Tokio time, so every timing oracle is exact virtual time and no
//! sockets are involved. Acceptance letters refer to leaf L1 in
//! `docs/plans/p13-controlled-network.md`.

use std::{future::Future, pin::Pin, sync::Mutex, time::Duration};

use super::*;
use crate::native_discovery::runtime::owner::RuntimeError;
use crate::network::NetworkError;
use crate::startup::resources::lookup_outcome;
use crate::startup::role::client::candidates::public_first_order;

type ConnectFuture = Pin<Box<dyn Future<Output = Result<Session, NetworkError>>>>;

/// The silent candidates use private/local scope like the recorded A5 record
/// (only the server's private address); public-scope probes use globally
/// routable addresses outside every documented local range.
fn dialed(addresses: &[SocketAddr]) -> Vec<SocketAddr> {
    addresses.to_vec()
}

/// Builds the connect seam: `silent` addresses never answer (pending), every
/// other address returns an immediate typed non-fatal refusal. Every dialed
/// address is recorded in order.
fn connect_seam(
    calls: Arc<Mutex<Vec<SocketAddr>>>,
    silent: Vec<SocketAddr>,
) -> impl FnMut(SocketAddr) -> ConnectFuture {
    move |address: SocketAddr| {
        calls.lock().expect("call log lock").push(address);
        if silent.contains(&address) {
            Box::pin(std::future::pending::<Result<Session, NetworkError>>()) as ConnectFuture
        } else {
            Box::pin(std::future::ready::<Result<Session, NetworkError>>(Err(
                NetworkError::Closed,
            ))) as ConnectFuture
        }
    }
}

fn log(calls: &Arc<Mutex<Vec<SocketAddr>>>) -> Vec<SocketAddr> {
    calls.lock().expect("call log lock").clone()
}

/// Public/reflexive-scope candidates are ordered ahead of private/local-scope
/// candidates, and both classes keep their record order; an ordered list is a
/// fixed point.
#[test]
fn public_first_order_keeps_both_class_orders() {
    let public_a = SocketAddr::from(([8, 8, 8, 8], 443));
    let public_b = SocketAddr::from(([9, 9, 9, 9], 443));
    let local_a = SocketAddr::from(([10, 0, 0, 1], 1000));
    let local_b = SocketAddr::from(([192, 168, 1, 1], 1001));
    let mut mixed = vec![local_a, public_a, local_b, public_b];
    public_first_order(&mut mixed);
    assert_eq!(mixed, vec![public_a, public_b, local_a, local_b]);
    public_first_order(&mut mixed);
    assert_eq!(mixed, vec![public_a, public_b, local_a, local_b]);
}

/// The documented heuristic: RFC 1918, CGNAT 100.64/10, IPv4 loopback and
/// link-local, IPv6 loopback and link-local and their IPv4-mapped forms are
/// private/local; everything else — including IPv6 global unicast and
/// unique-local addresses, which the documented list does not name — is
/// public/reflexive scope.
#[test]
fn scope_heuristic_matches_the_documented_local_ranges() {
    for text in [
        "10.1.2.3:1",
        "172.16.0.1:1",
        "172.31.255.255:1",
        "192.168.10.10:1",
        "100.64.0.0:1",
        "100.127.255.255:1",
        "127.0.0.1:1",
        "169.254.9.9:1",
        "[::1]:1",
        "[fe80::1]:1",
        "[febf::ffff]:1",
        "[::ffff:10.0.0.1]:1",
        "[::ffff:127.0.0.1]:1",
    ] {
        let address: SocketAddr = text.parse().expect("test address parses");
        assert!(
            candidate_is_local(address),
            "{address} must be private/local"
        );
    }
    for text in [
        "172.15.255.255:1",
        "172.32.0.1:1",
        "100.63.255.255:1",
        "100.128.0.0:1",
        "169.255.0.1:1",
        "8.8.8.8:53",
        "[2001:db8::1]:1",
        "[fc00::1]:1",
        "[::ffff:8.8.8.8]:1",
    ] {
        let address: SocketAddr = text.parse().expect("test address parses");
        assert!(
            !candidate_is_local(address),
            "{address} must be public/reflexive"
        );
    }
}

/// (a) With a silent first private/local candidate and a second candidate
/// that answers at once, one attempt still reaches the second candidate: the
/// first consumes exactly its one-second slice, not the attempt deadline.
/// The previous behavior ended the attempt on the first timeout.
#[tokio::test(start_paused = true)]
async fn silent_first_candidate_yields_to_the_second_inside_one_attempt() {
    let first = SocketAddr::from(([10, 0, 2, 2], 4242));
    let second = SocketAddr::from(([10, 0, 2, 3], 4243));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut failed = Vec::new();
    let mut candidates = dialed(&[first, second]);
    let started = Instant::now();
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        started + Duration::from_secs(10),
        None,
        connect_seam(Arc::clone(&calls), dialed(&[first])),
    )
    .await
    .expect("no fatal error: the exhausted list reaches the relay phase");
    assert!(outcome.is_none(), "both candidates failed, relay follows");
    assert_eq!(log(&calls), dialed(&[first, second]));
    assert_eq!(
        started.elapsed(),
        Duration::from_secs(1),
        "one slice, not the deadline"
    );
    assert!(candidates.is_empty(), "the exhausted list is cleared");
}

/// (b) Every timed-out candidate is dropped from the list: three silent
/// candidates are dialed exactly once each — no same-dial retry — and the
/// list is empty afterwards. They start 250 ms apart (leaf BDAY-6), so the
/// three slices overlap and end at 1.5 s instead of 3 s.
#[tokio::test(start_paused = true)]
async fn timed_out_candidates_are_dropped_and_not_retried_in_the_same_dial() {
    let addresses = dialed(&[
        SocketAddr::from(([10, 0, 2, 2], 4242)),
        SocketAddr::from(([10, 0, 2, 3], 4243)),
        SocketAddr::from(([10, 0, 2, 4], 4244)),
    ]);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut failed = Vec::new();
    let mut candidates = dialed(&addresses);
    let started = Instant::now();
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        started + Duration::from_secs(30),
        None,
        connect_seam(Arc::clone(&calls), dialed(&addresses)),
    )
    .await
    .expect("no fatal error");
    assert!(outcome.is_none());
    assert_eq!(
        log(&calls),
        addresses,
        "each silent candidate is dialed exactly once"
    );
    assert_eq!(
        started.elapsed(),
        Duration::from_millis(1_500),
        "three one-second slices that start 250 ms apart end together at 1.5 s"
    );
    assert!(candidates.is_empty());
    assert_eq!(failed, addresses, "each timed-out candidate is recorded");
}

/// (c) When nothing works the candidate phase still ends bounded inside the
/// unchanged attempt budget (the production default is 3 s): two silent
/// private/local candidates cost exactly two slices and hand the attempt to
/// the unchanged relay phase and typed `Exhausted` exit.
#[tokio::test(start_paused = true)]
async fn all_silent_candidates_end_bounded_inside_the_attempt_budget() {
    let first = SocketAddr::from(([10, 0, 2, 2], 4242));
    let second = SocketAddr::from(([127, 0, 0, 1], 4243));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut failed = Vec::new();
    let mut candidates = dialed(&[first, second]);
    let started = Instant::now();
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        started + Duration::from_secs(3),
        None,
        connect_seam(Arc::clone(&calls), dialed(&[first, second])),
    )
    .await
    .expect("no fatal error");
    assert!(
        outcome.is_none(),
        "the empty list reaches relay negotiation"
    );
    assert_eq!(
        started.elapsed(),
        Duration::from_millis(1_250),
        "two overlapping slices inside 3 s"
    );
}

/// (d) Under a punch channel a silent public-scope candidate is cut two seconds
/// before a three second deadline and not recorded as failed, so that the punch
/// runs in the same attempt; without one it keeps the full deadline and fails.
#[tokio::test(start_paused = true)]
async fn silent_public_first_candidate_leaves_the_punch_its_share_of_the_attempt() {
    let public = SocketAddr::from(([8, 8, 8, 8], 4242));
    for (punching, seconds) in [(true, 1), (false, 3)] {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut failed = Vec::new();
        let mut candidates = dialed(&[public]);
        let mut cut = false;
        let started = Instant::now();
        let outcome = dial_candidate_list(
            &mut candidates,
            &mut failed,
            started + Duration::from_secs(3),
            punching.then_some(&mut cut),
            connect_seam(Arc::clone(&calls), dialed(&[public])),
        )
        .await;
        assert!(
            matches!(outcome, Ok(None)),
            "no fatal error, list exhausted"
        );
        assert_eq!(log(&calls), dialed(&[public]));
        assert_eq!(failed.is_empty(), punching, "a cut is not a failure");
        assert_eq!(
            started.elapsed(),
            Duration::from_secs(seconds),
            "punching: {punching}"
        );
    }
}

/// (d) A public-scope candidate that answers (here with an immediate typed
/// refusal) is not delayed by the slice either: it is dropped at once and the
/// private/local candidate behind it gets its own slice.
#[tokio::test(start_paused = true)]
async fn answering_public_candidate_is_dropped_at_once_before_the_local_slice() {
    let public = SocketAddr::from(([8, 8, 8, 8], 4242));
    let local = SocketAddr::from(([10, 0, 2, 3], 4243));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut failed = Vec::new();
    let mut candidates = dialed(&[public, local]);
    let started = Instant::now();
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        started + Duration::from_secs(30),
        None,
        connect_seam(Arc::clone(&calls), dialed(&[local])),
    )
    .await
    .expect("no fatal error");
    assert!(outcome.is_none());
    assert_eq!(log(&calls), dialed(&[public, local]));
    assert_eq!(
        started.elapsed(),
        Duration::from_secs(1),
        "only the local slice waits"
    );
}

/// (e) The recorded A5 shape — a private-only record whose candidate is
/// silent — still reaches relay negotiation inside one attempt: the loop
/// reports the exhausted list after exactly one slice instead of ending the
/// attempt at the deadline. The relay phase itself is unchanged.
#[tokio::test(start_paused = true)]
async fn silent_private_only_record_reaches_the_relay_phase() {
    let private = SocketAddr::from(([10, 0, 2, 2], 4242));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut failed = Vec::new();
    let mut candidates = dialed(&[private]);
    let started = Instant::now();
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        started + Duration::from_secs(3),
        None,
        connect_seam(Arc::clone(&calls), dialed(&[private])),
    )
    .await
    .expect("no fatal error");
    assert!(
        outcome.is_none(),
        "relay negotiation follows the exhausted list"
    );
    assert_eq!(log(&calls), dialed(&[private]));
    assert_eq!(started.elapsed(), Duration::from_secs(1));
}

/// Typed-error contract unchanged (R1 scope guard): a denied-key refusal is
/// fatal and still ends the attempt immediately, without dialing further
/// candidates and without removing anything from the list.
#[tokio::test(start_paused = true)]
async fn denied_key_refusal_still_ends_the_attempt_immediately() {
    let denied = SocketAddr::from(([10, 0, 2, 2], 4242));
    let later = SocketAddr::from(([10, 0, 2, 3], 4243));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&calls);
    let mut connect = move |address: SocketAddr| {
        recorded.lock().expect("call log lock").push(address);
        if address == denied {
            Box::pin(std::future::ready::<Result<Session, NetworkError>>(Err(
                NetworkError::AccessDenied,
            ))) as ConnectFuture
        } else {
            Box::pin(std::future::pending::<Result<Session, NetworkError>>()) as ConnectFuture
        }
    };
    let mut failed = Vec::new();
    let mut candidates = dialed(&[denied, later]);
    let started = Instant::now();
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        started + Duration::from_secs(30),
        None,
        &mut connect,
    )
    .await;
    assert_eq!(
        outcome.err(),
        Some(DialError),
        "a denied key ends the attempt"
    );
    assert_eq!(log(&calls), dialed(&[denied]));
    assert_eq!(
        candidates,
        dialed(&[denied, later]),
        "the fatal path retains the list"
    );
    assert_eq!(
        started.elapsed(),
        Duration::ZERO,
        "no waiting on a denied key"
    );
}

/// L0: with no configured relay the negotiation phase does not exist. The
/// direct phase still ends bounded (one silent local candidate costs its
/// one-second slice, the list is exhausted) and the negotiation guard
/// answers `None`, so the attempt ends typed without any relay dial.
#[tokio::test(start_paused = true)]
async fn no_configured_relay_ends_the_attempt_typed_after_the_direct_phase() {
    let private = SocketAddr::from(([10, 0, 2, 2], 4242));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut failed = Vec::new();
    let mut candidates = dialed(&[private]);
    let started = Instant::now();
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        started + Duration::from_secs(3),
        None,
        connect_seam(Arc::clone(&calls), dialed(&[private])),
    )
    .await
    .expect("the direct phase ends bounded without a fatal error");
    assert!(outcome.is_none(), "the exhausted list reaches negotiation");
    assert_eq!(started.elapsed(), Duration::from_secs(1));
    assert_eq!(
        negotiation_target(&None),
        None,
        "no configured relay: the negotiation phase does not exist"
    );
}

/// NAT-L4e: with a punch channel the record lookup may hold the attempt for one second at
/// most, so the punch phase keeps the rest of the 3 s attempt; without one the lookup keeps
/// its five seconds and the attempt deadline still wins.
#[tokio::test(start_paused = true)]
async fn the_record_lookup_leaves_the_punch_phase_its_share_of_the_attempt() {
    let now = Instant::now();
    let attempt = now + Duration::from_secs(3);
    assert_eq!(
        resolve_budget(now, attempt, true),
        now + Duration::from_secs(1)
    );
    assert!(
        attempt - resolve_budget(now, attempt, true) >= Duration::from_secs(2),
        "the punch phase keeps at least two seconds of a three second attempt"
    );
    assert_eq!(resolve_budget(now, attempt, false), attempt);
    let long = now + Duration::from_secs(30);
    assert_eq!(
        resolve_budget(now, long, false),
        now + Duration::from_secs(5)
    );
    assert_eq!(
        resolve_budget(now, long, true),
        now + Duration::from_secs(1)
    );
    let short = now + Duration::from_millis(400);
    assert_eq!(
        resolve_budget(now, short, true),
        short,
        "a shorter attempt deadline always wins"
    );
}

/// The seam of the LOOKUP-LATE-1 cases: a lookup whose answer arrives through a channel
/// handshake, rendered by the same production token function the dialer uses. Every start of
/// the injected work increments `walks` and signals `started`, so a case can assert counts
/// only once the future has actually run. All waits stay timeout-bounded.
fn gated_lookup(
    walks: Arc<Mutex<usize>>,
) -> (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
    HeldLookup<Vec<SocketAddr>>,
) {
    let (release, gate) = tokio::sync::oneshot::channel::<()>();
    let (signal_started, started) = tokio::sync::oneshot::channel::<()>();
    let lookup = HeldLookup::spawn(
        {
            let walks = Arc::clone(&walks);
            async move {
                *walks.lock().expect("walk count lock") += 1;
                let _ = signal_started.send(());
                let _ = gate.await;
                Ok(vec![
                    "203.0.113.7:9001".parse::<SocketAddr>().expect("address"),
                ])
            }
        },
        |answer| lookup_outcome(answer.as_ref().map_or(0, Vec::len), answer.as_ref().err()),
    );
    (release, started, lookup)
}

/// LOOKUP-LATE-1a: a lookup the dial stopped waiting for emits its one existing-format line,
/// `late=yes` and elapsed from the original lookup start, as soon as it finishes — with no
/// further dial.
#[tokio::test(start_paused = true)]
async fn held_lookup_finishing_late_is_reported_found_once() {
    let walks = Arc::new(Mutex::new(0));
    let (release, mut started, mut lookup) = gated_lookup(Arc::clone(&walks));
    // The oracle measures from the original lookup start, proven by the start handshake.
    tokio::time::timeout(Duration::from_secs(1), &mut started)
        .await
        .expect("the injected work starts")
        .expect("start signal");
    let begin = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        lookup.wait(begin + Duration::from_secs(1)),
    )
    .await
    .expect("the bounded wait settles");
    assert!(result.is_none(), "empty-handed, lookup kept");
    release.send(()).expect("the gate opens");
    tokio::time::timeout(Duration::from_secs(1), lookup.finish())
        .await
        .expect("the lookup task exits after reporting");
    let lines = lookup.taken_lines();
    let [line] = lines.as_slice() else {
        panic!("exactly one line without any further dial, got {lines:?}");
    };
    assert_eq!(
        line, "shaar-client: record lookup outcome=found record=1 late=yes elapsed_ms=1000",
        "one line, late=yes, elapsed from the original lookup start"
    );
}

/// LOOKUP-LATE-1b: the same lookup fails after the dial stopped waiting; the line names the
/// failure token, still exactly once and still without any further dial.
#[tokio::test(start_paused = true)]
async fn held_lookup_finishing_late_reports_the_failure_token() {
    let (release, gate) = tokio::sync::oneshot::channel::<()>();
    let (signal_started, mut started) = tokio::sync::oneshot::channel::<()>();
    let mut lookup = HeldLookup::spawn(
        async move {
            let _ = signal_started.send(());
            let _ = gate.await;
            Err::<Vec<SocketAddr>, _>(RuntimeError::Closed)
        },
        |answer| lookup_outcome(0, answer.as_ref().err()),
    );
    // The oracle measures from the original lookup start, proven by the start handshake.
    tokio::time::timeout(Duration::from_secs(1), &mut started)
        .await
        .expect("the injected work starts")
        .expect("start signal");
    let begin = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        lookup.wait(begin + Duration::from_secs(1)),
    )
    .await
    .expect("the bounded wait settles");
    assert!(result.is_none(), "empty-handed, lookup kept");
    release.send(()).expect("the gate opens");
    tokio::time::timeout(Duration::from_secs(1), lookup.finish())
        .await
        .expect("the lookup task exits after reporting");
    assert_eq!(
        lookup.taken_lines(),
        vec!["shaar-client: record lookup outcome=failed:closed record=0 late=yes elapsed_ms=1000"],
    );
}

/// LOOKUP-LATE-1c: a later dial collects the same logged result — the answer is reused, no
/// second line is emitted and no second walk is started.
#[tokio::test(start_paused = true)]
async fn later_dial_collects_the_same_logged_result_once_without_a_second_walk() {
    let walks = Arc::new(Mutex::new(0));
    let (release, mut started, mut lookup) = gated_lookup(Arc::clone(&walks));
    let begin = Instant::now();
    tokio::time::timeout(Duration::from_secs(1), &mut started)
        .await
        .expect("the injected work starts")
        .expect("start signal");
    assert_eq!(
        *walks.lock().expect("walk count lock"),
        1,
        "exactly one walk started"
    );
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        lookup.wait(begin + Duration::from_secs(1)),
    )
    .await
    .expect("the bounded wait settles");
    assert!(result.is_none(), "empty-handed, lookup kept");
    release.send(()).expect("the gate opens");
    tokio::time::timeout(Duration::from_secs(1), lookup.finish())
        .await
        .expect("the late line is reported");
    assert_eq!(lookup.taken_lines().len(), 1, "the late line only");
    // The later dial: the stored result is reused, silently, with no new walk.
    let (took, answer) = tokio::time::timeout(
        Duration::from_secs(1),
        lookup.wait(Instant::now() + Duration::from_secs(5)),
    )
    .await
    .expect("bounded collection")
    .expect("the answer is reused");
    assert_eq!(
        answer.expect("found"),
        vec!["203.0.113.7:9001".parse::<SocketAddr>().expect("address")]
    );
    assert!(
        took >= Duration::from_secs(1),
        "the reused elapsed time is kept from the original lookup start"
    );
    assert_eq!(*walks.lock().expect("walk count lock"), 1, "no second walk");
    assert!(
        lookup.taken_lines().is_empty(),
        "the collecting dial emits no second line"
    );
    assert!(
        !lookup.has_task(),
        "the walk is consumed: a further dial starts a fresh lookup only then"
    );
}

/// LOOKUP-LATE-1d: closing while the lookup is still pending aborts that same task — no line is
/// emitted and no logger task survives the abort.
#[tokio::test(start_paused = true)]
async fn closing_aborts_the_held_lookup_without_a_line_or_a_surviving_logger() {
    let walks = Arc::new(Mutex::new(0));
    let (_release, mut started, mut lookup) = gated_lookup(walks);
    // The close aborts a demonstrably live lookup: the handshake proves the task reached
    // the held gate before the wait begins.
    tokio::time::timeout(Duration::from_secs(1), &mut started)
        .await
        .expect("the injected work starts")
        .expect("start signal");
    let begin = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        lookup.wait(begin + Duration::from_secs(1)),
    )
    .await
    .expect("the bounded wait settles");
    assert!(result.is_none(), "empty-handed, lookup kept");
    tokio::time::timeout(Duration::from_secs(5), lookup.abort_and_wait())
        .await
        .expect("the aborted task is joined");
    assert!(
        lookup.taken_lines().is_empty(),
        "an aborted lookup emits no line"
    );
    assert!(!lookup.has_task(), "no logger task survives the abort");
}

/// A stored answer is handed over even when the dial that asks has no budget left: a finished
/// lookup was always collected, whatever the time.
#[tokio::test(start_paused = true)]
async fn a_stored_answer_is_collected_even_with_a_spent_budget() {
    let walks = Arc::new(Mutex::new(0));
    let (release, mut started, mut lookup) = gated_lookup(walks);
    tokio::time::timeout(Duration::from_secs(1), &mut started)
        .await
        .expect("the injected work starts")
        .expect("start signal");
    release.send(()).expect("the gate opens");
    // The woken lookup task runs ahead of this one, to the point where it holds its answer.
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    let answer = tokio::time::timeout(Duration::from_secs(1), lookup.wait(Instant::now()))
        .await
        .expect("the bounded collection settles")
        .expect("the stored answer is handed over");
    assert_eq!(answer.1.expect("found").len(), 1);
    let lines = lookup.taken_lines();
    assert!(
        matches!(lines.as_slice(), [line] if line.contains("late=no")),
        "one line, from the dial that collected it in time: {lines:?}"
    );
    tokio::time::timeout(Duration::from_secs(1), lookup.finish())
        .await
        .expect("the reporter task exits without a second line");
    assert!(lookup.taken_lines().is_empty(), "no second line");
}

/// An aborted lookup is spent: the slot can be dropped and the next dial starts afresh.
#[tokio::test(start_paused = true)]
async fn an_aborted_lookup_is_spent_so_the_slot_can_be_refilled() {
    let walks = Arc::new(Mutex::new(0));
    let (_release, mut started, mut lookup) = gated_lookup(walks);
    tokio::time::timeout(Duration::from_secs(1), &mut started)
        .await
        .expect("the injected work starts")
        .expect("start signal");
    assert!(!lookup.is_spent(), "a running lookup is not spent");
    tokio::time::timeout(Duration::from_secs(5), lookup.abort_and_wait())
        .await
        .expect("the aborted task is joined");
    assert!(lookup.is_spent(), "an aborted lookup is spent");
    let again = tokio::time::timeout(
        Duration::from_secs(1),
        lookup.wait(Instant::now() + Duration::from_secs(1)),
    )
    .await
    .expect("the bounded wait settles");
    assert!(again.is_none(), "a spent lookup answers nothing");
}

/// Dropping the holder drops the lookup future with it: no reporter task is left parked.
#[tokio::test(start_paused = true)]
async fn dropping_the_holder_ends_the_lookup_task() {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Dropped(Arc<AtomicBool>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let ended = Arc::new(AtomicBool::new(false));
    let guard = Dropped(Arc::clone(&ended));
    let (signal_started, started) = tokio::sync::oneshot::channel::<()>();
    let lookup = HeldLookup::spawn(
        async move {
            let _guard = guard;
            let _ = signal_started.send(());
            std::future::pending::<Result<Vec<SocketAddr>, RuntimeError>>().await
        },
        |answer| lookup_outcome(answer.as_ref().map_or(0, Vec::len), answer.as_ref().err()),
    );
    tokio::time::timeout(Duration::from_secs(1), started)
        .await
        .expect("the injected work starts")
        .expect("start signal");
    drop(lookup);
    for _ in 0..16 {
        if ended.load(Ordering::SeqCst) {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        ended.load(Ordering::SeqCst),
        "the lookup future was dropped"
    );
}
