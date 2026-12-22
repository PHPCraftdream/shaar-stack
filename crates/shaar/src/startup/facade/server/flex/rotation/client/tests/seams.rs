//! The walk over the candidates of a key, the turn of the standby and the repeat of a
//! refused request, with hand-made exchanges on a paused clock.

use std::cell::Cell;
use std::future::{pending, ready};
use std::net::SocketAddr;
use std::time::Duration;

use tokio::time::Instant;

use super::super::route::within_share;
use super::super::{or_stand_by, persist, walk};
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

#[tokio::test(start_paused = true)]
async fn the_standby_is_asked_only_after_the_native_candidates_and_never_after_a_denial() {
    let asked = Cell::new(0);
    let standby = || {
        asked.set(asked.get() + 1);
        ready(Outcome::Ok(Answer::NoRotation))
    };
    let answered = or_stand_by(ready(Ok(Answer::Accepted)), standby).await;
    assert_eq!(answered, Ok(Answer::Accepted));
    let denied = or_stand_by(ready(Err(NetworkError::AccessDenied)), standby).await;
    assert_eq!(denied, Err(NetworkError::AccessDenied));
    assert_eq!(asked.get(), 0);

    let failed = or_stand_by(ready(Err(NetworkError::Closed)), standby).await;
    assert_eq!(failed, Ok(Answer::NoRotation));
    assert_eq!(asked.get(), 1);

    // Silent candidates are cut after their 10 s together.
    let started = Instant::now();
    let outcome = or_stand_by(pending::<Outcome>(), standby).await;
    assert_eq!(outcome, Ok(Answer::NoRotation));
    assert!(took(started, Duration::from_secs(10)));

    // A silent standby ends with the bound of the whole request.
    let started = Instant::now();
    let outcome = or_stand_by(pending::<Outcome>(), pending::<Outcome>).await;
    assert_eq!(outcome, Err(NetworkError::Deadline));
    assert!(took(started, Duration::from_secs(20)));
}

#[tokio::test(start_paused = true)]
async fn a_lookup_beside_a_standby_has_ten_seconds_and_keeps_why_it_missed() {
    let found = within_share(ready(Ok(vec![candidate(1)]))).await;
    assert!(
        matches!(&found, Ok((addresses, None)) if addresses == &[candidate(1)]),
        "{found:?}"
    );
    for miss in [PeerError::NotFound, PeerError::LookupFailed] {
        let missed = within_share(ready(Err(SdkError::Peer(miss)))).await;
        assert!(
            matches!(&missed, Ok((addresses, Some(why))) if addresses.is_empty() && *why == miss),
            "{missed:?}"
        );
    }
    let started = Instant::now();
    let slow = within_share(pending()).await;
    assert!(
        matches!(slow, Ok((_, Some(PeerError::LookupFailed)))),
        "{slow:?}"
    );
    assert!(took(started, Duration::from_secs(10)));
    let stopped = within_share(ready(Err(SdkError::Closed))).await;
    assert!(matches!(stopped, Err(SdkError::Closed)), "{stopped:?}");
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
