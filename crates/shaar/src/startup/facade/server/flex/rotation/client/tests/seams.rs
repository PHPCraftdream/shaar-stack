//! The walk over the candidates of a key and the repeat of a refused request, with
//! hand-made exchanges on a paused clock.

use std::cell::Cell;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::time::Instant;

use super::super::{persist, walk};
use crate::network::{Answer, FailureKind, NetworkError};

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
