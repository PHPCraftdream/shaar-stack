//! Cases of the staggered direct-candidate loop (leaf BDAY-6) over a fake `connect` seam under
//! paused Tokio time: every timing oracle is exact virtual time and no socket is involved. The
//! success value is a plain number, so the winner can be told without a real session.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::{future::Future, pin::Pin};

use super::*;

fn dialed(addresses: &[SocketAddr]) -> Vec<SocketAddr> {
    addresses.to_vec()
}

type ValueFuture = Pin<Box<dyn Future<Output = Result<u32, NetworkError>>>>;

/// A connect that never answers and records when it is dropped.
struct Silent(Arc<AtomicBool>);

impl Future for Silent {
    type Output = Result<u32, NetworkError>;

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Pending
    }
}

impl Drop for Silent {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

type StartLog = Arc<Mutex<Vec<(SocketAddr, Duration)>>>;

fn starts(log: &StartLog) -> Vec<(SocketAddr, Duration)> {
    log.lock().expect("start log lock").clone()
}

/// The first session wins: a silent first candidate is joined by the second after one stagger,
/// the second answers, and the silent first is dropped at once. Turns red if the candidates are
/// dialed one after another again (the answer would come at the first slice or the deadline) or
/// if the loser is left running.
#[tokio::test(start_paused = true)]
async fn the_first_session_wins_and_a_silent_candidate_is_dropped() {
    let silent = SocketAddr::from(([8, 8, 8, 8], 4242));
    let answering = SocketAddr::from(([9, 9, 9, 9], 4243));
    let dropped = Arc::new(AtomicBool::new(false));
    let log: StartLog = Arc::new(Mutex::new(Vec::new()));
    let begin = Instant::now();
    let (flag, record) = (Arc::clone(&dropped), Arc::clone(&log));
    let connect = move |address: SocketAddr| -> ValueFuture {
        record
            .lock()
            .expect("start log lock")
            .push((address, begin.elapsed()));
        if address == silent {
            Box::pin(Silent(Arc::clone(&flag)))
        } else {
            Box::pin(std::future::ready(Ok(7)))
        }
    };
    let (mut candidates, mut failed) = (dialed(&[silent, answering]), Vec::new());
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        begin + Duration::from_secs(3),
        None,
        connect,
    )
    .await;
    assert!(matches!(outcome, Ok(Some(7))));
    assert_eq!(
        starts(&log),
        vec![(silent, Duration::ZERO), (answering, CANDIDATE_STAGGER)]
    );
    assert_eq!(begin.elapsed(), CANDIDATE_STAGGER, "no waiting for a slice");
    assert!(
        dropped.load(Ordering::SeqCst),
        "the silent loser is dropped"
    );
    assert!(candidates.is_empty() && failed.is_empty());
}

/// A first candidate that answers at once starts nobody else. Turns red if every candidate is
/// dialed at the start.
#[tokio::test(start_paused = true)]
async fn an_answering_first_candidate_starts_no_other_dial() {
    let first = SocketAddr::from(([8, 8, 8, 8], 4242));
    let second = SocketAddr::from(([9, 9, 9, 9], 4243));
    let log: StartLog = Arc::new(Mutex::new(Vec::new()));
    let begin = Instant::now();
    let record = Arc::clone(&log);
    let connect = move |address: SocketAddr| -> ValueFuture {
        record
            .lock()
            .expect("start log lock")
            .push((address, begin.elapsed()));
        Box::pin(std::future::ready(Ok(1)))
    };
    let (mut candidates, mut failed) = (dialed(&[first, second]), Vec::new());
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        begin + Duration::from_secs(3),
        None,
        connect,
    )
    .await;
    assert!(matches!(outcome, Ok(Some(1))));
    assert_eq!(starts(&log), vec![(first, Duration::ZERO)]);
}

/// A record of silent public candidates costs one attempt, not one attempt each (runs 36 to 55
/// spent 7 to 14 s that way): four candidates start 250 ms apart and all end at the deadline of
/// 3 s, every one of them recorded as failed. Turns red if the loop goes back to one candidate
/// per attempt deadline.
#[tokio::test(start_paused = true)]
async fn silent_public_candidates_start_a_stagger_apart_and_end_at_one_deadline() {
    let addresses = dialed(&[
        SocketAddr::from(([8, 8, 8, 8], 4242)),
        SocketAddr::from(([8, 8, 4, 4], 4243)),
        SocketAddr::from(([9, 9, 9, 9], 4244)),
        SocketAddr::from(([1, 1, 1, 1], 4245)),
    ]);
    let log: StartLog = Arc::new(Mutex::new(Vec::new()));
    let begin = Instant::now();
    let (record, flag) = (Arc::clone(&log), Arc::new(AtomicBool::new(false)));
    let connect = move |address: SocketAddr| -> ValueFuture {
        record
            .lock()
            .expect("start log lock")
            .push((address, begin.elapsed()));
        Box::pin(Silent(Arc::clone(&flag)))
    };
    let (mut candidates, mut failed) = (addresses.clone(), Vec::new());
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        begin + Duration::from_secs(3),
        None,
        connect,
    )
    .await;
    assert!(matches!(outcome, Ok(None)), "the list is exhausted");
    let expected: Vec<(SocketAddr, Duration)> = (0..)
        .map(|index| CANDIDATE_STAGGER * index)
        .zip(addresses.iter())
        .map(|(at, address)| (*address, at))
        .collect();
    assert_eq!(starts(&log), expected);
    assert_eq!(begin.elapsed(), Duration::from_secs(3));
    assert_eq!(
        failed.len(),
        4,
        "every silent candidate is recorded as failed"
    );
    assert!(candidates.is_empty());
}

/// A candidate that is refused at once does not make the next one wait for the stagger. Turns
/// red if the stagger is applied after a failure.
#[tokio::test(start_paused = true)]
async fn a_fast_refusal_starts_the_next_candidate_at_once() {
    let refused = SocketAddr::from(([8, 8, 8, 8], 4242));
    let silent = SocketAddr::from(([9, 9, 9, 9], 4243));
    let log: StartLog = Arc::new(Mutex::new(Vec::new()));
    let begin = Instant::now();
    let (record, flag) = (Arc::clone(&log), Arc::new(AtomicBool::new(false)));
    let connect = move |address: SocketAddr| -> ValueFuture {
        record
            .lock()
            .expect("start log lock")
            .push((address, begin.elapsed()));
        if address == refused {
            Box::pin(std::future::ready(Err(NetworkError::Closed)))
        } else {
            Box::pin(Silent(Arc::clone(&flag)))
        }
    };
    let (mut candidates, mut failed) = (dialed(&[refused, silent]), Vec::new());
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        begin + Duration::from_secs(3),
        None,
        connect,
    )
    .await;
    assert!(matches!(outcome, Ok(None)));
    assert_eq!(
        starts(&log),
        vec![(refused, Duration::ZERO), (silent, Duration::ZERO)]
    );
    assert_eq!(failed.len(), 2);
}

/// A deadline that ends before the stagger leaves the candidates that were not started in the
/// list for the next attempt, and the one that was started is recorded as failed. Turns red if
/// the unstarted ones are dropped with it or the attempt does not end typed.
#[tokio::test(start_paused = true)]
async fn a_deadline_before_the_stagger_keeps_the_candidates_that_never_started() {
    let first = SocketAddr::from(([8, 8, 8, 8], 4242));
    let second = SocketAddr::from(([9, 9, 9, 9], 4243));
    let third = SocketAddr::from(([1, 1, 1, 1], 4244));
    let log: StartLog = Arc::new(Mutex::new(Vec::new()));
    let begin = Instant::now();
    let (record, flag) = (Arc::clone(&log), Arc::new(AtomicBool::new(false)));
    let connect = move |address: SocketAddr| -> ValueFuture {
        record
            .lock()
            .expect("start log lock")
            .push((address, begin.elapsed()));
        Box::pin(Silent(Arc::clone(&flag)))
    };
    let (mut candidates, mut failed) = (dialed(&[first, second, third]), Vec::new());
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        begin + Duration::from_millis(100),
        None,
        connect,
    )
    .await;
    assert_eq!(
        outcome.err(),
        Some(DialError),
        "the deadline ends the attempt"
    );
    assert_eq!(starts(&log), vec![(first, Duration::ZERO)]);
    assert_eq!(failed, dialed(&[first]));
    assert_eq!(candidates, dialed(&[second, third]));
}

/// A denial from a candidate that started later ends the attempt at once and keeps the whole
/// list, as the denial of the first does. Turns red if a denial is taken for an ordinary failure
/// once more than one candidate is in flight.
#[tokio::test(start_paused = true)]
async fn a_denial_from_a_later_candidate_ends_the_attempt_and_keeps_the_list() {
    let silent = SocketAddr::from(([8, 8, 8, 8], 4242));
    let denied = SocketAddr::from(([9, 9, 9, 9], 4243));
    let begin = Instant::now();
    let flag = Arc::new(AtomicBool::new(false));
    let connect = move |address: SocketAddr| -> ValueFuture {
        if address == denied {
            Box::pin(std::future::ready(Err(NetworkError::AccessDenied)))
        } else {
            Box::pin(Silent(Arc::clone(&flag)))
        }
    };
    let (mut candidates, mut failed) = (dialed(&[silent, denied]), Vec::new());
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        begin + Duration::from_secs(3),
        None,
        connect,
    )
    .await;
    assert_eq!(outcome.err(), Some(DialError));
    assert_eq!(begin.elapsed(), CANDIDATE_STAGGER);
    assert_eq!(candidates, dialed(&[silent, denied]));
}

/// A fresh record does not list again an address that already failed for it, and lists the
/// others in their order (leaf BDAY-6). Turns red if the failed set is ignored, so every cycle
/// of attempts would spend its slice on the same silent address before the punch.
#[test]
fn a_failed_address_is_not_listed_again_for_the_same_record() {
    let a = SocketAddr::from(([8, 8, 8, 8], 4242));
    let b = SocketAddr::from(([9, 9, 9, 9], 4243));
    let c = SocketAddr::from(([10, 0, 2, 2], 4244));
    let mut record = dialed(&[a, b, c]);
    without_failed(&mut record, &[b]);
    assert_eq!(record, dialed(&[a, c]));
    without_failed(&mut record, &[]);
    assert_eq!(record, dialed(&[a, c]), "nothing failed, nothing dropped");
    without_failed(&mut record, &[c, a]);
    assert!(
        record.is_empty(),
        "a record of failed addresses lists nothing"
    );
}

/// Under a punch channel four silent public candidates share one limit, so the last one, started
/// at 750 ms, ends with the first at 1 s. None of them has failed: they stay listed in their
/// order, and the next call gives them the whole deadline and records them. Turns red if each gets
/// a limit of its own, or they are recorded as failed when cut, or are cut a second time.
#[tokio::test(start_paused = true)]
async fn a_cut_public_candidate_is_kept_and_is_not_cut_twice() {
    let addresses = dialed(&[
        SocketAddr::from(([8, 8, 8, 8], 4242)),
        SocketAddr::from(([8, 8, 4, 4], 4243)),
        SocketAddr::from(([9, 9, 9, 9], 4244)),
        SocketAddr::from(([1, 1, 1, 1], 4245)),
    ]);
    let flag = Arc::new(AtomicBool::new(false));
    let connect = move |_: SocketAddr| -> ValueFuture { Box::pin(Silent(Arc::clone(&flag))) };
    let (mut candidates, mut failed) = (addresses.clone(), Vec::new());
    let mut cut = false;
    let begin = Instant::now();
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        begin + Duration::from_secs(3),
        Some(&mut cut),
        connect.clone(),
    )
    .await;
    assert!(matches!(outcome, Ok(None)));
    assert_eq!(begin.elapsed(), Duration::from_secs(1));
    assert!(cut && failed.is_empty());
    assert_eq!(candidates, addresses);
    let begin = Instant::now();
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        begin + Duration::from_secs(3),
        Some(&mut cut),
        connect,
    )
    .await;
    assert!(matches!(outcome, Ok(None)));
    assert_eq!(begin.elapsed(), Duration::from_secs(3));
    assert_eq!(failed.len(), addresses.len());
    assert!(candidates.is_empty());
}

/// With the least time that is cut, private candidates started after a public one end by its
/// limit too, so the punch keeps one exchange budget; they have not failed. Turns red if their
/// slices run on past the shared limit.
#[tokio::test(start_paused = true)]
async fn staggered_silent_candidates_leave_the_punch_its_exchange_budget() {
    let addresses = dialed(&[
        SocketAddr::from(([8, 8, 8, 8], 4242)),
        SocketAddr::from(([10, 0, 2, 2], 4243)),
        SocketAddr::from(([10, 0, 2, 3], 4244)),
        SocketAddr::from(([10, 0, 2, 4], 4245)),
    ]);
    let flag = Arc::new(AtomicBool::new(false));
    let connect = move |_: SocketAddr| -> ValueFuture { Box::pin(Silent(Arc::clone(&flag))) };
    let (mut candidates, mut failed) = (addresses.clone(), Vec::new());
    let mut cut = false;
    let left = Duration::from_millis(2_500);
    let begin = Instant::now();
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        begin + left,
        Some(&mut cut),
        connect,
    )
    .await;
    assert!(matches!(outcome, Ok(None)));
    assert_eq!(left - begin.elapsed(), EXCHANGE_BUDGET);
    assert!(cut && failed.is_empty());
    assert_eq!(candidates, addresses);
}

/// A real handshake of 1.5 s is cut by the first direct phase and reached by the next one, and an
/// empty list before it does not use the limit up. Turns red if a cut address is dropped or
/// recorded as failed, or if the limit applies again.
#[tokio::test(start_paused = true)]
async fn a_slow_public_candidate_is_reached_in_the_next_direct_phase() {
    let public = SocketAddr::from(([8, 8, 8, 8], 4242));
    let answer_after = Duration::from_millis(1_500);
    let connect = move |_: SocketAddr| -> ValueFuture {
        Box::pin(async move {
            tokio::time::sleep(answer_after).await;
            Ok(5)
        })
    };
    let (mut candidates, mut failed) = (Vec::new(), Vec::new());
    let mut cut = false;
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        Instant::now() + Duration::from_secs(3),
        Some(&mut cut),
        connect,
    )
    .await;
    assert!(matches!(outcome, Ok(None)) && !cut);
    candidates.push(public);
    let begin = Instant::now();
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        begin + Duration::from_secs(3),
        Some(&mut cut),
        connect,
    )
    .await;
    assert!(matches!(outcome, Ok(None)));
    assert_eq!(begin.elapsed(), Duration::from_secs(1));
    assert!(cut && failed.is_empty());
    assert_eq!(candidates, dialed(&[public]));
    let begin = Instant::now();
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        begin + Duration::from_secs(3),
        Some(&mut cut),
        connect,
    )
    .await;
    assert!(matches!(outcome, Ok(Some(5))));
    assert_eq!(begin.elapsed(), answer_after);
}

/// A public candidate that answers inside its limit still wins under a punch channel. Turns red
/// if the limit is shorter than 900 ms of a 3 s attempt.
#[tokio::test(start_paused = true)]
async fn a_public_candidate_answering_inside_its_limit_wins_under_a_punch_channel() {
    let public = SocketAddr::from(([8, 8, 8, 8], 4242));
    let answer_after = Duration::from_millis(900);
    let begin = Instant::now();
    let connect = move |_: SocketAddr| -> ValueFuture {
        Box::pin(async move {
            tokio::time::sleep(answer_after).await;
            Ok(5)
        })
    };
    let (mut candidates, mut failed) = (dialed(&[public]), Vec::new());
    let mut cut = false;
    let outcome = dial_candidate_list(
        &mut candidates,
        &mut failed,
        begin + Duration::from_secs(3),
        Some(&mut cut),
        connect,
    )
    .await;
    assert!(matches!(outcome, Ok(Some(5))));
    assert_eq!(begin.elapsed(), answer_after);
    assert!(!cut && failed.is_empty());
}

/// An attempt with too little time left, as after a lookup of 1 s, is not cut: the public
/// candidate keeps the whole deadline, fails as before, and the one cut stays unused.
#[tokio::test(start_paused = true)]
async fn an_attempt_too_short_to_cut_keeps_the_deadline_and_the_cut() {
    let public = SocketAddr::from(([8, 8, 8, 8], 4242));
    for left in [400, 2_000, 2_499].map(Duration::from_millis) {
        let flag = Arc::new(AtomicBool::new(false));
        let connect = move |_: SocketAddr| -> ValueFuture { Box::pin(Silent(Arc::clone(&flag))) };
        let (mut candidates, mut failed) = (dialed(&[public]), Vec::new());
        let mut cut = false;
        let begin = Instant::now();
        let outcome = dial_candidate_list(
            &mut candidates,
            &mut failed,
            begin + left,
            Some(&mut cut),
            connect,
        )
        .await;
        assert!(matches!(outcome, Ok(None)));
        assert_eq!(begin.elapsed(), left);
        assert_eq!(failed, dialed(&[public]));
        assert!(!cut, "nothing was cut");
    }
}

/// A default attempt is cut two seconds before its deadline.
#[tokio::test(start_paused = true)]
async fn the_punch_limit_leaves_the_punch_its_share_of_a_default_attempt() {
    let now = Instant::now();
    let attempt = Duration::from_millis(crate::path::PolicyConfig::default().attempt_timeout);
    let deadline = now + attempt;
    assert_eq!(
        punch_limit(now, deadline),
        Some(deadline - Duration::from_secs(2))
    );
}
