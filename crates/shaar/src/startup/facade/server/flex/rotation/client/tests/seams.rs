//! The walk over the candidates of a key, the turn of the standby and the repeat of a
//! refused request, with hand-made exchanges on a paused clock.

use std::cell::Cell;
use std::future::{pending, ready};
use std::net::SocketAddr;
use std::time::Duration;

use tokio::time::{Instant, sleep};

use super::super::{Rival, found_then_walked, or_stand_by, persist, target_failure, walk};
use crate::RotationFailure;
use crate::network::{Answer, FailureKind, NetworkError};
use crate::startup::facade::{PeerError, SdkError};

type Outcome = Result<Answer, NetworkError>;

fn candidate(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn took(started: Instant, expected: Duration) -> bool {
    let elapsed = started.elapsed();
    elapsed >= expected && elapsed < expected + Duration::from_millis(100)
}

#[tokio::test(start_paused = true)]
async fn the_walk_goes_on_until_a_candidate_answers() {
    let both = [candidate(1), candidate(2)];
    let refused = NetworkError::Connect {
        kind: FailureKind::Refused,
    };
    for failure in [NetworkError::Deadline, refused] {
        let outcome = walk(&both, |to| async move {
            if to == candidate(1) {
                Err(failure)
            } else {
                Ok(Answer::Accepted)
            }
        })
        .await;
        assert_eq!(outcome, Ok(Answer::Accepted), "after {failure:?}");
    }
    let outcome = walk(&both, |to| async move {
        Err(if to == candidate(1) {
            NetworkError::Deadline
        } else {
            refused
        })
    })
    .await;
    assert_eq!(outcome, Err(refused), "the last failure is reported");

    // A silent candidate is cut at its own bound of 10 s.
    let started = Instant::now();
    let outcome = walk(&both, |to| async move {
        if to == candidate(1) {
            std::future::pending::<Outcome>().await
        } else {
            Ok(Answer::Accepted)
        }
    })
    .await;
    assert_eq!(outcome, Ok(Answer::Accepted));
    assert!(took(started, Duration::from_secs(10)));
}

#[tokio::test(start_paused = true)]
async fn the_walk_stops_at_a_denial_and_at_its_total_bound() {
    let many = [1, 2, 3, 4, 5].map(candidate);
    let asked = Cell::new(0);
    let outcome = walk(&many, |_| {
        asked.set(asked.get() + 1);
        std::future::ready(Outcome::Err(NetworkError::AccessDenied))
    })
    .await;
    assert_eq!(outcome, Err(NetworkError::AccessDenied));
    assert_eq!(asked.get(), 1, "a denial is final");

    asked.set(0);
    let started = Instant::now();
    let outcome = walk(&many, |_| {
        asked.set(asked.get() + 1);
        std::future::pending::<Outcome>()
    })
    .await;
    assert_eq!(outcome, Err(NetworkError::Deadline));
    assert!(took(started, Duration::from_secs(20)), "not 10 s for each");
    assert!(asked.get() < many.len());
}

fn missed() -> Result<Answer, SdkError> {
    Err(SdkError::Peer(PeerError::NotFound))
}

#[tokio::test(start_paused = true)]
async fn the_standby_starts_after_the_native_path_has_failed_or_had_its_share() {
    let asked = Cell::new(0);
    let standby = || {
        asked.set(asked.get() + 1);
        ready(Outcome::Ok(Answer::NoRotation))
    };
    let answer = ready(Ok(Answer::Accepted));
    let answered = or_stand_by(answer, standby, &Rival::default(), || false).await;
    assert!(matches!(answered, Ok(Answer::Accepted)), "{answered:?}");
    let refused = Err(SdkError::Network(NetworkError::AccessDenied));
    let denied = or_stand_by(ready(refused), standby, &Rival::default(), || false).await;
    assert!(
        matches!(denied, Err(SdkError::Network(NetworkError::AccessDenied))),
        "a denial is final: {denied:?}"
    );
    assert_eq!(asked.get(), 0);

    let started = Instant::now();
    let failed = or_stand_by(ready(missed()), standby, &Rival::default(), || false).await;
    assert!(matches!(failed, Ok(Answer::NoRotation)), "{failed:?}");
    assert!(took(started, Duration::ZERO));
    assert_eq!(asked.get(), 1);

    // A silent native path: the standby starts at 10 s and answers beside it.
    let started = Instant::now();
    let outcome = or_stand_by(pending(), standby, &Rival::default(), || false).await;
    assert!(matches!(outcome, Ok(Answer::NoRotation)), "{outcome:?}");
    assert!(took(started, Duration::from_secs(10)));

    // A silent standby ends 20 s after the request began.
    let started = Instant::now();
    let rival = Rival::default();
    let outcome = or_stand_by(ready(missed()), pending::<Outcome>, &rival, || false).await;
    assert!(
        matches!(outcome, Err(SdkError::Peer(PeerError::NotFound))),
        "{outcome:?}"
    );
    assert!(took(started, Duration::from_secs(20)));
}

/// Regression: a silent first address once used up the whole share of the native path.
#[tokio::test(start_paused = true)]
async fn a_silent_first_candidate_does_not_hide_the_second_beside_a_standby() {
    let both = vec![candidate(1), candidate(2)];
    let rival = Rival::default();
    let send = |to: SocketAddr| async move {
        if to == candidate(1) {
            pending::<Outcome>().await
        } else {
            sleep(Duration::from_secs(2)).await;
            Ok(Answer::Accepted)
        }
    };
    let native = found_then_walked(ready(Ok(both)), send, &rival);
    let standby = || ready(Outcome::Err(NetworkError::Deadline));
    let started = Instant::now();
    let outcome = or_stand_by(native, standby, &rival, || false).await;
    assert!(matches!(outcome, Ok(Answer::Accepted)), "{outcome:?}");
    assert!(took(started, Duration::from_secs(12)));
}

/// Regression: a lookup that waited for its turn, or was slow, was once dropped at 10 s.
#[tokio::test(start_paused = true)]
async fn a_slow_lookup_is_still_used_beside_a_standby_that_failed() {
    let started = Instant::now();
    let lookup = async {
        sleep(Duration::from_secs(45)).await;
        Ok::<_, SdkError>(vec![candidate(1)])
    };
    let rival = Rival::default();
    let send = |_: SocketAddr| ready(Outcome::Ok(Answer::Accepted));
    let native = found_then_walked(lookup, send, &rival);
    let asked = Cell::new(None);
    let standby = || {
        asked.set(Some(started.elapsed()));
        ready(Outcome::Err(NetworkError::Capacity))
    };
    let outcome = or_stand_by(native, standby, &rival, || false).await;
    assert!(matches!(outcome, Ok(Answer::Accepted)), "{outcome:?}");
    assert!(took(started, Duration::from_secs(45)));
    let at = asked.get().expect("the standby ran beside the lookup");
    assert!(at >= Duration::from_secs(10) && at < Duration::from_secs(11));
}

/// Regression: the standby took the one control connection of the contact from a working
/// candidate, then failed, and the request failed with direct working.
#[tokio::test(start_paused = true)]
async fn a_candidate_that_the_standby_shut_out_is_walked_again_once_the_standby_failed() {
    let held = Cell::new(false);
    let attempts = Cell::new(0);
    let (held, attempts) = (&held, &attempts);
    // The second candidate reaches a Server that holds one control connection.
    let send = |to: SocketAddr| {
        persist(move || async move {
            if to == candidate(1) {
                return pending::<Outcome>().await;
            }
            sleep(Duration::from_millis(100)).await;
            attempts.set(attempts.get() + 1);
            if held.get() {
                Err(NetworkError::Protocol)
            } else {
                Ok(Answer::Accepted)
            }
        })
    };
    let rival = Rival::default();
    let both = vec![candidate(1), candidate(2)];
    let native = found_then_walked(ready(Ok(both)), send, &rival);
    // It takes the connection first, and its answer is then lost.
    let standby = || async move {
        held.set(true);
        sleep(Duration::from_secs(5)).await;
        held.set(false);
        Outcome::Err(NetworkError::Deadline)
    };
    let started = Instant::now();
    let outcome = or_stand_by(native, standby, &rival, || false).await;
    assert!(matches!(outcome, Ok(Answer::Accepted)), "{outcome:?}");
    assert_eq!(attempts.get(), 5, "four beside the standby, one after it");
    // The standby fails at 15 s; the walk again waits out the silent candidate.
    assert!(took(started, Duration::from_millis(25_100)));
}

/// A capacity close before the standby started is not of its making: no second walk.
#[tokio::test(start_paused = true)]
async fn a_capacity_close_before_the_standby_is_not_walked_again() {
    let attempts = Cell::new(0);
    let attempts = &attempts;
    let send = |_: SocketAddr| {
        persist(move || {
            attempts.set(attempts.get() + 1);
            ready(Outcome::Err(NetworkError::Protocol))
        })
    };
    let rival = Rival::default();
    let native = found_then_walked(ready(Ok(vec![candidate(1)])), send, &rival);
    let standby = || ready(Outcome::Err(NetworkError::Deadline));
    let started = Instant::now();
    let outcome = or_stand_by(native, standby, &rival, || false).await;
    assert!(
        matches!(outcome, Err(SdkError::Network(NetworkError::Deadline))),
        "{outcome:?}"
    );
    assert_eq!(attempts.get(), 4);
    assert!(took(started, Duration::from_millis(1400)));
}

/// Regression: local failures and a stop were once reported as the lookup's miss.
#[tokio::test(start_paused = true)]
async fn only_a_destination_that_was_not_reached_is_reported_as_the_lookups_miss() {
    for error in [
        NetworkError::Deadline,
        NetworkError::Connect {
            kind: FailureKind::Refused,
        },
        NetworkError::Handshake {
            kind: FailureKind::Other,
        },
    ] {
        let standby = || ready(Outcome::Err(error));
        let outcome = or_stand_by(ready(missed()), standby, &Rival::default(), || false).await;
        assert!(
            matches!(outcome, Err(SdkError::Peer(PeerError::NotFound))),
            "{error:?}: {outcome:?}"
        );
    }
    for error in [
        NetworkError::Capacity,
        NetworkError::Closed,
        NetworkError::Protocol,
    ] {
        let standby = || ready(Outcome::Err(error));
        let outcome = or_stand_by(ready(missed()), standby, &Rival::default(), || false).await;
        assert!(
            matches!(&outcome, Err(SdkError::Network(kept)) if *kept == error),
            "{error:?}: {outcome:?}"
        );
    }
    let denial = || ready(Outcome::Err(NetworkError::AccessDenied));
    let denied = or_stand_by(ready(missed()), denial, &Rival::default(), || true).await;
    assert!(
        matches!(denied, Err(SdkError::Network(NetworkError::AccessDenied))),
        "a denial over the standby stays one: {denied:?}"
    );
    let unreached = || ready(Outcome::Err(NetworkError::Deadline));
    let stopped = or_stand_by(ready(missed()), unreached, &Rival::default(), || true).await;
    assert!(matches!(stopped, Err(SdkError::Closed)), "{stopped:?}");

    // A binding that the own Server does not give is no denial of the destination.
    let local = SdkError::Network(NetworkError::Capacity);
    assert!(matches!(
        target_failure(local),
        SdkError::Rotation(RotationFailure::TargetUnreachable)
    ));
}

/// Runs `persist` over an exchange that fails `failures` times with `error` and then
/// answers; returns the outcome and how often it was asked.
async fn asked_over(error: NetworkError, failures: u32) -> (Outcome, u32) {
    let asked = Cell::new(0);
    let outcome = persist(|| {
        asked.set(asked.get() + 1);
        std::future::ready(if asked.get() <= failures {
            Err(error)
        } else {
            Ok(Answer::NoRotation)
        })
    })
    .await;
    (outcome, asked.get())
}

#[tokio::test(start_paused = true)]
async fn a_capacity_close_is_asked_again_and_nothing_else_is() {
    let started = Instant::now();
    let passed = asked_over(NetworkError::Protocol, 2).await;
    assert_eq!(passed, (Ok(Answer::NoRotation), 3));
    assert!(took(started, Duration::from_millis(600)));

    let closed = FailureKind::Closed;
    for error in [
        NetworkError::Protocol,
        NetworkError::Closed,
        NetworkError::Connect { kind: closed },
        NetworkError::Handshake { kind: closed },
    ] {
        let started = Instant::now();
        assert_eq!(asked_over(error, u32::MAX).await, (Err(error), 4));
        assert!(took(started, Duration::from_millis(1400)));
    }
    for error in [
        NetworkError::AccessDenied,
        NetworkError::Deadline,
        NetworkError::Capacity,
        NetworkError::Connect {
            kind: FailureKind::Refused,
        },
        NetworkError::Handshake {
            kind: FailureKind::Other,
        },
    ] {
        assert_eq!(asked_over(error, u32::MAX).await, (Err(error), 1));
    }
}
