//! The lane machinery of a messenger peer: pure classifications, the busy-resolver wait and
//! the destination places of lanes that ended for want of a record.

use std::cell::Cell;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::Instant;

use super::{Lanes, gone_error, peer_down, session_gone, wanted, while_busy};
use crate::identity::{Identity, PeerKey};
use crate::native_discovery::runtime::owner::RuntimeError;
use crate::network::{FailureKind, ForwardError, NetworkError};
use crate::startup::facade::{PeerError, SdkError};

#[tokio::test(start_paused = true)]
async fn a_busy_resolver_is_asked_again_until_the_bound() {
    let deadline = Instant::now() + Duration::from_secs(5);
    let asked = Cell::new(0);
    let answer = while_busy(deadline, || {
        asked.set(asked.get() + 1);
        std::future::ready(if asked.get() < 3 {
            Err(RuntimeError::ResolveBusy)
        } else {
            Ok(asked.get())
        })
    })
    .await;
    assert!(matches!(answer, Ok(3)), "{answer:?}");
    let held: Result<(), _> = while_busy(deadline, || {
        std::future::ready(Err(RuntimeError::ResolveBusy))
    })
    .await;
    assert!(matches!(held, Err(RuntimeError::ResolveBusy)), "{held:?}");
    assert!(Instant::now() <= deadline, "no pause outlives the bound");
    assert!(Instant::now() + Duration::from_secs(1) > deadline);
}

#[tokio::test]
async fn an_open_is_dropped_once_its_caller_gave_up() {
    let (mut reply, answer) = oneshot::channel::<()>();
    let alive = Arc::new(());
    let held = Arc::clone(&alive);
    let mut waiting = Box::pin(wanted(&mut reply, async move {
        let _held = held;
        std::future::pending::<()>().await;
    }));
    assert!(futures::poll!(waiting.as_mut()).is_pending());
    drop(answer);
    assert_eq!(waiting.await, None);
    assert_eq!(Arc::strong_count(&alive), 1, "the open was dropped");
}

#[test]
fn peer_down_classifies_only_direct_reachability_failures() {
    let cases = [
        (SdkError::Network(NetworkError::Deadline), true),
        (
            SdkError::Network(NetworkError::Connect {
                kind: FailureKind::Refused,
            }),
            true,
        ),
        (
            SdkError::Network(NetworkError::Handshake {
                kind: FailureKind::Closed,
            }),
            true,
        ),
        (
            SdkError::Network(NetworkError::NativePath {
                kind: FailureKind::Unreachable,
            }),
            true,
        ),
        (SdkError::Network(NetworkError::AccessDenied), false),
        (SdkError::Network(NetworkError::PeerMismatch), false),
        (SdkError::Network(NetworkError::Capacity), false),
        (SdkError::Closed, false),
        (SdkError::Forward(ForwardError::Deadline), false),
        (SdkError::Forward(ForwardError::PathUnavailable), false),
        (SdkError::Peer(PeerError::NotFound), false),
    ];
    for (error, expected) in &cases {
        assert_eq!(peer_down(error), *expected, "unexpected class of {error:?}");
    }
}

#[test]
fn an_ended_lane_keeps_the_typed_denial_of_its_role_and_otherwise_reports_the_peer_down() {
    let denied = Err(SdkError::Network(NetworkError::AccessDenied));
    let mismatch = Err(SdkError::Network(NetworkError::PeerMismatch));
    let ended = Err(SdkError::Network(NetworkError::Deadline));
    let closed = SdkError::Closed;
    assert!(matches!(
        gone_error(true, &closed, &denied),
        SdkError::Network(NetworkError::AccessDenied)
    ));
    assert!(matches!(
        gone_error(true, &closed, &mismatch),
        SdkError::Network(NetworkError::PeerMismatch)
    ));
    assert!(matches!(
        gone_error(true, &closed, &ended),
        SdkError::Peer(PeerError::PeerDown)
    ));
    assert!(matches!(
        gone_error(true, &closed, &Ok(())),
        SdkError::Peer(PeerError::PeerDown)
    ));
    assert!(matches!(
        gone_error(false, &closed, &denied),
        SdkError::Closed
    ));
    assert!(matches!(
        gone_error(false, &closed, &Ok(())),
        SdkError::Closed
    ));
    // The open heard the denial and the stop won over the role's own report of it.
    let heard = SdkError::Forward(ForwardError::AccessDenied);
    assert!(matches!(
        gone_error(true, &heard, &Ok(())),
        SdkError::Network(NetworkError::AccessDenied)
    ));
    let plain = SdkError::Forward(ForwardError::PeerClosed);
    assert!(matches!(
        gone_error(true, &plain, &Ok(())),
        SdkError::Peer(PeerError::PeerDown)
    ));
}

#[test]
fn only_a_gone_session_ends_a_lane_and_only_a_direct_lane_loses_it_to_the_peer() {
    let closed = SdkError::Closed;
    let peer_closed = SdkError::Forward(ForwardError::PeerClosed);
    let path = SdkError::Forward(ForwardError::PathUnavailable);
    let denied = SdkError::Forward(ForwardError::AccessDenied);
    for (direct, error, expected) in [
        (true, &closed, true),
        (false, &closed, true),
        (true, &peer_closed, true),
        (true, &path, true),
        (true, &denied, true),
        (false, &peer_closed, false),
        (false, &path, false),
        (false, &denied, false),
    ] {
        assert_eq!(session_gone(direct, error), expected, "{direct} {error:?}");
    }
    for error in [
        SdkError::Forward(ForwardError::Deadline),
        SdkError::Forward(ForwardError::LimitReached),
        SdkError::Forward(ForwardError::StreamReset),
        SdkError::Peer(PeerError::NotFound),
    ] {
        assert!(!session_gone(true, &error), "{error:?} keeps the lane");
    }
}

/// Turns red if a lane that ended for want of a record keeps its destination place, or if a
/// place is taken from a lane that did not.
#[test]
fn lanes_ended_for_want_of_a_record_leave_their_places() {
    let key = |tag: u8| PeerKey::of(&Identity::from_seed([tag; 32]));
    let mut lanes = Lanes::new(16);
    for tag in 0..17 {
        let lane = lanes.register(key(tag)).expect("an ended lane makes room");
        lane.unfound();
    }
    let mut lanes = Lanes::new(1);
    lanes.register(key(1)).expect("a free place");
    let refused = lanes.register(key(2));
    assert!(matches!(
        refused,
        Err(SdkError::Peer(PeerError::LimitReached { limit: 1 }))
    ));
}
