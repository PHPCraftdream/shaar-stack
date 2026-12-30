//! The lane machinery of a messenger peer: pure classifications, the busy-resolver wait and
//! the destination places of lanes that ended for want of a record.

use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, timeout};

use super::handle::wanted;
use super::{
    AttachedClient, LaneClient, LaneHandle, LaneOpenReply, Lanes, Search, gone_error, open_beside,
    peer_down, run_lane, session_gone, start_client, while_busy,
};
use crate::identity::{Identity, PeerKey};
use crate::native_discovery::runtime::owner::RuntimeError;
use crate::network::{FailureKind, ForwardError, NetworkError};
use crate::startup::facade::client::keep_denial;
use crate::startup::facade::tests::direct;
use crate::startup::facade::{PeerError, SdkError, denial_candidate};
use crate::startup::role::LaneAddresses;
use crate::{AllowList, Server, SessionClose};

/// The bound of a wait that a lane ends at once: a hang detector.
const PROMPT: Duration = Duration::from_secs(10);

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
fn denial_candidate_classifies_every_forward_and_network_variant() {
    let cases = [
        (SdkError::Forward(ForwardError::InvalidTarget), false),
        (SdkError::Forward(ForwardError::Capacity), false),
        (SdkError::Forward(ForwardError::AccessDenied), false),
        (SdkError::Forward(ForwardError::PathUnavailable), true),
        (SdkError::Forward(ForwardError::PeerClosed), true),
        (SdkError::Forward(ForwardError::TargetUnavailable), false),
        (SdkError::Forward(ForwardError::Protocol), true),
        (SdkError::Forward(ForwardError::Deadline), true),
        (SdkError::Forward(ForwardError::StreamReset), true),
        (SdkError::Forward(ForwardError::TaskFailure), false),
        (SdkError::Forward(ForwardError::LimitReached), false),
        (
            SdkError::Forward(ForwardError::Io(std::io::ErrorKind::Other)),
            true,
        ),
        (SdkError::Network(NetworkError::InvalidLimits), false),
        (SdkError::Network(NetworkError::AllowlistTooLarge), false),
        (SdkError::Network(NetworkError::InvalidAddress), false),
        (
            SdkError::Network(NetworkError::InvalidConnectionSetting { field: "field" }),
            false,
        ),
        (SdkError::Network(NetworkError::Capacity), false),
        (SdkError::Network(NetworkError::Closed), false),
        (SdkError::Network(NetworkError::Deadline), false),
        (SdkError::Network(NetworkError::AccessDenied), false),
        (SdkError::Network(NetworkError::PeerMismatch), false),
        (SdkError::Network(NetworkError::Protocol), false),
        (
            SdkError::Network(NetworkError::Bind {
                kind: FailureKind::Other,
            }),
            false,
        ),
        (
            SdkError::Network(NetworkError::Connect {
                kind: FailureKind::Other,
            }),
            false,
        ),
        (
            SdkError::Network(NetworkError::Handshake {
                kind: FailureKind::Other,
            }),
            false,
        ),
        (
            SdkError::Network(NetworkError::Signaling {
                kind: FailureKind::Other,
            }),
            false,
        ),
        (
            SdkError::Network(NetworkError::SignalingOperation {
                kind: FailureKind::Other,
            }),
            false,
        ),
        (
            SdkError::Network(NetworkError::NativePath {
                kind: FailureKind::Other,
            }),
            false,
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(denial_candidate(&error), expected, "{error:?}");
    }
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
        (SdkError::AccessDenied, false),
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
    let denied = Err(SdkError::AccessDenied);
    let mismatch = Err(SdkError::Network(NetworkError::PeerMismatch));
    let ended = Err(SdkError::Network(NetworkError::Deadline));
    let closed = SdkError::Closed;
    assert!(matches!(
        gone_error(true, &closed, &denied),
        SdkError::AccessDenied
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
    let heard = SdkError::AccessDenied;
    assert!(matches!(
        gone_error(true, &heard, &Ok(())),
        SdkError::AccessDenied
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
    let denied = SdkError::AccessDenied;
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

/// Turns red if an open that was refused with a typed answer waits for the record lookup.
#[tokio::test]
async fn a_typed_refusal_does_not_wait_for_the_lookup() {
    let refusing = AttachedClient::refusing(ForwardError::AccessDenied).await;
    let mut client = LaneClient::Attached(refusing);
    let endless = Box::pin(std::future::pending());
    let mut search = Some(Search::new(LaneAddresses::looking(), endless));
    let answered = timeout(PROMPT, open_beside(&mut client, &mut search, || true)).await;
    let refused = matches!(answered, Ok(Err(SdkError::AccessDenied)));
    assert!(refused, "{answered:?}");
    client.request_stop();
    client.wait().await.expect("the scripted role joins");
}

/// Turns red if a lane whose open was refused stays after its lookup then finds no record.
#[tokio::test]
async fn a_lane_refused_before_an_empty_lookup_leaves_when_it_answers() {
    let key = |tag: u8| PeerKey::of(&Identity::from_seed([tag; 32]));
    let refusing = AttachedClient::refusing(ForwardError::Capacity).await;
    let (answer, asked) = oneshot::channel::<()>();
    let lookup = async move {
        let _ = asked.await;
        Err(SdkError::Peer(PeerError::NotFound))
    };
    let search = Search::new(LaneAddresses::looking(), Box::pin(lookup));
    let mut lanes = Lanes::new(1);
    let lane = lanes.register(key(1)).expect("a free place");
    let (opens, commands) = mpsc::channel::<LaneOpenReply>(4);
    let (_stop, stopped) = watch::channel(false);
    let (_server_stop, server_stopped) = watch::channel(false);
    let task = tokio::spawn(run_lane(
        LaneClient::Attached(refusing),
        Some(search),
        commands,
        stopped,
        server_stopped,
        Arc::downgrade(&lane),
        Arc::default(),
    ));
    let (reply, refused) = oneshot::channel();
    opens
        .send(LaneOpenReply { closes: 0, reply })
        .await
        .expect("the lane takes the open");
    let refused = timeout(PROMPT, refused)
        .await
        .expect("the open is answered while the lookup runs")
        .expect("the lane answers");
    assert!(matches!(
        refused,
        Err(SdkError::Forward(ForwardError::Capacity))
    ));
    assert!(!lane.is_unfound(), "the lookup still runs");

    answer.send(()).expect("the lookup waits");
    let left = timeout(PROMPT, task).await.expect("the lane ends");
    let left = left.expect("the lane task does not panic");
    assert!(left.is_none(), "a lane that leaves joins its own client");
    assert!(lane.is_unfound());
    lanes.register(key(2)).expect("the place is free");
}

/// Turns red if a failed open ends a lane without a record whose route has come up meanwhile, as
/// when an old standby dies after the punched direct path stands.
#[tokio::test]
async fn a_lane_with_a_route_outlives_a_failed_open_and_an_empty_lookup() {
    let key = PeerKey::of(&Identity::from_seed([3; 32]));
    let refusing = AttachedClient::refusing(ForwardError::PathUnavailable).await;
    let refusing = refusing.with_path(crate::StreamPath::Native);
    let lookup = async { Err(SdkError::Peer(PeerError::NotFound)) };
    let search = Search::new(LaneAddresses::looking(), Box::pin(lookup));
    let lane = Lanes::new(1).register(key).expect("a free place");
    let (opens, commands) = mpsc::channel::<LaneOpenReply>(4);
    let (stop, stopped) = watch::channel(false);
    let (_server_stop, server_stopped) = watch::channel(false);
    let task = tokio::spawn(run_lane(
        LaneClient::Attached(refusing),
        Some(search),
        commands,
        stopped,
        server_stopped,
        Arc::downgrade(&lane),
        Arc::default(),
    ));
    for _ in 0..2 {
        let (reply, answer) = oneshot::channel();
        let sent = opens.send(LaneOpenReply { closes: 0, reply }).await;
        sent.expect("the lane stays");
        let answer = timeout(PROMPT, answer).await.expect("in time");
        let answer = answer.expect("the lane answers");
        let unavailable = matches!(
            answer,
            Err(SdkError::Forward(ForwardError::PathUnavailable))
        );
        assert!(unavailable, "{answer:?}");
    }
    assert!(!lane.is_unfound());
    stop.send(true).expect("the lane runs");
    let joined = timeout(PROMPT, task).await.expect("the lane stops");
    joined.expect("no panic").expect("the client joins");
}

/// A close invalidates an open queued before the lane receiver first polls it.
#[tokio::test]
async fn an_unpolled_open_from_before_close_is_rejected_and_a_fresh_open_runs() {
    let key = PeerKey::of(&Identity::from_seed([0xD1; 32]));
    let refusing = AttachedClient::refusing(ForwardError::Capacity).await;
    let lane = Lanes::new(1).register(key).expect("a free place");
    let (opens, commands) = mpsc::channel::<LaneOpenReply>(4);
    let (stop, stopped) = watch::channel(false);
    let (_server_stop, server_stopped) = watch::channel(false);

    let (stale_reply, stale_answer) = oneshot::channel();
    opens
        .send(LaneOpenReply {
            closes: 0,
            reply: stale_reply,
        })
        .await
        .expect("the stale open queues before the lane starts");
    lane.closes.send_modify(|closes| *closes += 1);
    let task = tokio::spawn(run_lane(
        LaneClient::Attached(refusing),
        None,
        commands,
        stopped,
        server_stopped,
        Arc::downgrade(&lane),
        Arc::default(),
    ));
    let stale = timeout(PROMPT, stale_answer)
        .await
        .expect("stale open answered")
        .expect("lane answers stale open");
    assert!(matches!(stale, Err(SdkError::Closed)), "{stale:?}");

    let (fresh_reply, fresh_answer) = oneshot::channel();
    opens
        .send(LaneOpenReply {
            closes: 1,
            reply: fresh_reply,
        })
        .await
        .expect("fresh open queues");
    let fresh = timeout(PROMPT, fresh_answer)
        .await
        .expect("fresh open answered")
        .expect("lane answers fresh open");
    assert!(matches!(
        fresh,
        Err(SdkError::Forward(ForwardError::Capacity))
    ));
    stop.send(true).expect("lane stop signal is open");
    timeout(PROMPT, task)
        .await
        .expect("lane stops")
        .expect("lane task does not panic")
        .expect("client joins");
}

#[test]
fn a_stop_that_beat_the_close_keeps_the_heard_denial() {
    let denied = keep_denial(Ok(()), true);
    assert!(matches!(denied, Err(SdkError::AccessDenied)), "{denied:?}");
    assert!(keep_denial(Ok(()), false).is_ok());
    let failed = keep_denial(Err(SdkError::Closed), true);
    assert!(matches!(failed, Err(SdkError::Closed)), "{failed:?}");
}

/// Turns red if an open that arrives after a denied lane answered its queue reads
/// the destination as down.
#[tokio::test]
async fn an_open_after_the_drain_of_a_denied_lane_keeps_the_denial() {
    let calls = Arc::new(AtomicUsize::new(0));
    let caller = direct::fresh_identity();
    let caller_key = PeerKey::of(&caller);
    let builder = Server::builder(direct::fresh_identity())
        .allow(AllowList::new([caller_key]).expect("the list is valid"))
        .bind(direct::loopback())
        .handler(direct::pong_handler(calls));
    let server = timeout(PROMPT, builder.build().expect("builds").start())
        .await
        .expect("started in time")
        .expect("the Server starts");
    let (_server_stop, server_stopped) = watch::channel(false);
    let at = server.local_addr().expect("a bound address");
    let client = start_client(
        &caller,
        server.key(),
        at,
        crate::ConnectionSettings::default(),
        Default::default(),
        server_stopped.clone(),
    )
    .await
    .expect("the allowed key starts");
    // The Server holds the session before the key is removed.
    direct::exchange(&client, b"live").await;
    server
        .control()
        .remove_key(caller_key, SessionClose::CloseLive)
        .expect("removed");

    let lane = Lanes::new(1).register(server.key()).expect("a place");
    let (opens, commands) = mpsc::channel::<LaneOpenReply>(4);
    let (stop, stopped) = watch::channel(false);
    let handle = LaneHandle::new(opens, stop, None, crate::ConnectionObserver::ended(), None);
    let mut queued = Vec::new();
    for _ in 0..2 {
        let (reply, answer) = oneshot::channel();
        handle
            .opens
            .send(LaneOpenReply { closes: 0, reply })
            .await
            .expect("queued");
        queued.push(answer);
    }
    let task = tokio::spawn(run_lane(
        LaneClient::Direct(client),
        None,
        commands,
        stopped,
        server_stopped,
        Arc::downgrade(&lane),
        handle.denial(),
    ));
    for answer in queued {
        let refused = timeout(PROMPT, answer)
            .await
            .expect("answered in time")
            .expect("the lane answers");
        assert!(
            matches!(refused, Err(SdkError::AccessDenied)),
            "{refused:?}"
        );
    }
    let _ = timeout(PROMPT, task).await.expect("the lane ends");
    let (reply, _answer) = oneshot::channel();
    assert!(
        handle
            .opens
            .send(LaneOpenReply { closes: 0, reply })
            .await
            .is_err(),
        "the queue closed"
    );
    let late = handle.unanswered(false, true);
    assert!(matches!(late, SdkError::AccessDenied), "{late:?}");
    let cut = handle.unanswered(true, true);
    assert!(matches!(cut, SdkError::Closed), "{cut:?}");
    timeout(PROMPT, server.shutdown())
        .await
        .expect("stopped in time")
        .expect("the Server stops cleanly");
}
