use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use tokio::sync::{Semaphore, mpsc, watch};

use super::{ContactRetry, Peer, PeerTarget};
use crate::identity::{Identity, PeerKey};
use crate::network::ForwardError;
use crate::startup::facade::server::lane::{
    LANE_QUEUE, Lane, LaneActions, LaneEnd, LaneHandle, LaneOpenReply, Lanes,
};
use crate::startup::facade::{PeerError, SdkError};

fn identity([first, second]: [u8; 2]) -> Identity {
    let mut seed = [0; 32];
    seed[..2].copy_from_slice(&[first, second]);
    Identity::from_seed(seed)
}

fn key(seed: [u8; 2]) -> PeerKey {
    PeerKey::of(&identity(seed))
}

fn peer_with_lane(caller: [u8; 2], target: PeerKey, handle: LaneHandle) -> (Peer, Arc<Lane>) {
    let mut lanes = Lanes::new(1);
    let lane = lanes
        .register(target)
        .expect("the destination slot is available");
    lane.install(handle);
    let (_stopped, server_stop) = watch::channel(false);
    let identity = identity(caller);
    let address = PeerKey::of(&identity);
    (
        Peer {
            address,
            identity,
            direct: true,
            connection: crate::ConnectionSettings::default(),
            server: None,
            stack: None,
            lanes: Arc::new(std::sync::Mutex::new(lanes)),
            retries: std::sync::Mutex::default(),
            stopping: AtomicBool::new(false),
            server_stop,
            cursor: None,
            failure: None,
            next: 0,
            rotation_slots: Semaphore::new(1),
            lookup_turn: Arc::new(Semaphore::new(1)),
        },
        lane,
    )
}

impl Peer {
    /// The number of registered destinations (test oracle only).
    pub(crate) fn destination_count(&self) -> usize {
        self.lanes
            .lock()
            .expect("the peer lane map lock")
            .by_key
            .len()
    }
}

/// A Peer of the shape with a network, where every retry value acts; its one place is free again.
async fn peer_without_lane(caller: [u8; 2]) -> Peer {
    let target = key([0xE1, 0x40]);
    let (opens, _commands) = mpsc::channel::<LaneOpenReply>(LANE_QUEUE);
    let stop = watch::channel(false).0;
    let observer = crate::ConnectionObserver::ended();
    let handle = LaneHandle::new(opens, stop, None, observer, None);
    let (mut peer, _lane) = peer_with_lane(caller, target, handle);
    assert!(peer.forget(target).await.unwrap());
    peer.direct = false;
    peer
}

/// Turns red if a refused value replaces the good ones or does not name its field, or if
/// `None` or a forgotten contact leaves values behind.
#[tokio::test]
async fn the_retry_values_of_a_contact_are_checked_kept_cleared_and_forgotten() {
    let peer = peer_without_lane([0xE1, 0x41]).await;
    let target = key([0xE1, 0x42]);
    let role = peer.connection;
    let retry = ContactRetry::default()
        .with_loss_grace_ms(1_200)
        .with_retry_base_ms(700)
        .with_retry_cap_ms(5_000)
        .with_maintenance_cap_ms(50_000)
        .with_max_attempts(8);
    let own = role
        .with_loss_grace_ms(1_200)
        .with_retry_base_ms(700)
        .with_retry_cap_ms(5_000)
        .with_maintenance_cap_ms(50_000)
        .with_max_attempts(8);
    peer.set_contact_retry(target, Some(retry)).unwrap();
    assert_eq!(peer.connection_of(target), own);
    let other = key([0xE1, 0x43]);
    assert_eq!(peer.connection_of(other), role, "no other");
    let default = ContactRetry::default();
    peer.set_contact_retry(other, Some(default)).unwrap();
    assert_eq!(
        peer.connection_of(other),
        role,
        "an empty value set keeps the values of the Peer"
    );

    let refused = retry.with_retry_cap_ms(100);
    let error = peer.set_contact_retry(target, Some(refused)).unwrap_err();
    assert!(
        matches!(
            error,
            SdkError::Network(crate::network::NetworkError::InvalidConnectionSetting {
                field: "connection.retry_cap_ms"
            })
        ),
        "{error:?}"
    );
    assert_eq!(peer.connection_of(target), own, "the good values stay");

    peer.set_contact_retry(target, None).unwrap();
    assert_eq!(peer.connection_of(target), role);
    peer.set_contact_retry(target, Some(retry)).unwrap();
    assert!(!peer.forget(target).await.unwrap(), "no lane is there");
    assert_eq!(peer.connection_of(target), role);
}

/// Turns red if values take a destination place or go with a lane that found no route, or if
/// their number has no bound.
#[tokio::test]
async fn retry_values_take_no_place_outlive_a_failed_lane_and_are_bounded() {
    let peer = peer_without_lane([0xE1, 0x45]).await;
    let target = key([0xE1, 0x44]);
    let retry = ContactRetry::default()
        .with_loss_grace_ms(1_200)
        .with_retry_base_ms(700)
        .with_retry_cap_ms(5_000)
        .with_maintenance_cap_ms(50_000)
        .with_max_attempts(8);
    peer.set_contact_retry(target, Some(retry)).unwrap();
    assert_eq!(peer.destination_count(), 0);
    drop(peer.claim(target).expect("the one place is free"));
    assert_eq!(peer.destination_count(), 0, "a first dial that failed");
    assert_eq!(peer.connection_of(target).max_attempts, Some(8));
    for other in 1..super::HARD_PEER_LIMIT {
        let other = key([0xE2, u8::try_from(other).unwrap()]);
        peer.set_contact_retry(other, Some(retry)).unwrap();
    }
    let full = peer.set_contact_retry(key([0xE3, 1]), Some(retry));
    assert!(
        matches!(
            full,
            Err(SdkError::Peer(super::PeerError::LimitReached {
                limit: super::HARD_PEER_LIMIT
            }))
        ),
        "{full:?}"
    );
    peer.set_contact_retry(target, Some(retry))
        .expect("a contact that has values may change them");
}

#[tokio::test]
async fn held_close_notification_does_not_hold_cancelled_first_build_slot() {
    let target = key([0xE1, 0x4A]);
    let other = key([0xE1, 0x4B]);
    let peer = peer_without_lane([0xE1, 0x49]).await;
    let claim = peer
        .claim(target)
        .expect("the destination slot is available");
    let close_notification = peer
        .close_notification(target)
        .expect("registered lane has a close notification target");
    let (holding, held) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let close = tokio::spawn(async move {
        holding
            .send(())
            .expect("test is waiting for close to hold its target");
        let _close_notification = close_notification;
        released.await.expect("test releases close");
    });
    held.await.expect("close now holds its notification target");

    // Cancel the first build while close is still holding the sender. Its target
    // must not keep the lane (and its map entry) alive.
    drop(claim);
    assert_eq!(peer.destination_count(), 0);
    drop(
        peer.claim(other)
            .expect("the cancelled build freed the only slot"),
    );
    release.send(()).expect("close is still holding its target");
    close.await.expect("close task completes");
}

#[tokio::test]
async fn connect_rechecks_delivered_reply_against_captured_generation() {
    let target_key = key([0xE1, 0x03]);
    let denied = Arc::new(AtomicBool::new(false));
    let (opens, mut commands) = mpsc::channel::<LaneOpenReply>(LANE_QUEUE);
    let (stop, _stopped) = watch::channel(false);
    let original = LaneHandle::new(
        opens,
        stop,
        None,
        crate::ConnectionObserver::ended(),
        Some(Arc::clone(&denied)),
    );
    let (peer, lane) = peer_with_lane([0xE1, 0x02], target_key, original);

    let target = PeerTarget::direct(target_key, SocketAddr::from(([127, 0, 0, 1], 1)));
    let mut connect = pin!(peer.connect(target));
    assert!(matches!(
        std::future::Future::poll(connect.as_mut(), &mut Context::from_waker(Waker::noop())),
        Poll::Pending
    ));
    let reply = commands
        .try_recv()
        .expect("connect queued its lane request")
        .reply;

    // Replace the map's current handle while this caller still awaits the original reply.
    let (replacement_opens, _replacement_commands) = mpsc::channel::<LaneOpenReply>(LANE_QUEUE);
    let (replacement_stop, _replacement_stopped) = watch::channel(false);
    lane.install(LaneHandle::new(
        replacement_opens,
        replacement_stop,
        None,
        crate::ConnectionObserver::ended(),
        Some(Arc::new(AtomicBool::new(false))),
    ));
    reply
        .send(Err(SdkError::Forward(ForwardError::Deadline)))
        .expect("the outer caller remains waiting");
    denied.store(true, Ordering::SeqCst);
    assert!(matches!(connect.await, Err(SdkError::AccessDenied)));
}

#[tokio::test]
async fn connect_preserves_ordinary_failure_without_denial() {
    let target_key = key([0xE1, 0x05]);
    let denied = Arc::new(AtomicBool::new(false));
    let (opens, mut commands) = mpsc::channel::<LaneOpenReply>(LANE_QUEUE);
    let (stop, _stopped) = watch::channel(false);
    let handle = LaneHandle::new(
        opens,
        stop,
        None,
        crate::ConnectionObserver::ended(),
        Some(denied),
    );
    let (peer, _lane) = peer_with_lane([0xE1, 0x04], target_key, handle);
    let mut connect = pin!(peer.connect(PeerTarget::direct(
        target_key,
        SocketAddr::from(([127, 0, 0, 1], 1)),
    )));
    assert!(matches!(
        std::future::Future::poll(connect.as_mut(), &mut Context::from_waker(Waker::noop())),
        Poll::Pending
    ));
    let reply = commands
        .try_recv()
        .expect("connect queued its lane request")
        .reply;
    reply
        .send(Err(SdkError::Forward(ForwardError::Deadline)))
        .expect("the outer caller remains waiting");
    assert!(matches!(
        connect.await,
        Err(SdkError::Forward(ForwardError::Deadline))
    ));
}

#[tokio::test]
async fn connect_keeps_a_typed_target_failure_despite_a_published_denial() {
    let target_key = key([0xE1, 0x07]);
    let denied = Arc::new(AtomicBool::new(true));
    let (opens, mut commands) = mpsc::channel::<LaneOpenReply>(LANE_QUEUE);
    let (stop, _stopped) = watch::channel(false);
    let handle = LaneHandle::new(
        opens,
        stop,
        None,
        crate::ConnectionObserver::ended(),
        Some(denied),
    );
    let (peer, _lane) = peer_with_lane([0xE1, 0x06], target_key, handle);
    let mut connect = pin!(peer.connect(PeerTarget::direct(
        target_key,
        SocketAddr::from(([127, 0, 0, 1], 1)),
    )));
    assert!(matches!(
        std::future::Future::poll(connect.as_mut(), &mut Context::from_waker(Waker::noop())),
        Poll::Pending
    ));
    let reply = commands
        .try_recv()
        .expect("connect queued its lane request")
        .reply;
    reply
        .send(Err(SdkError::Forward(ForwardError::TargetUnavailable)))
        .expect("the outer caller remains waiting");
    assert!(matches!(
        connect.await,
        Err(SdkError::Forward(ForwardError::TargetUnavailable))
    ));
}

/// Turns red if an open whose lane is ending is answered while the queue of that lane still takes
/// opens: the next one would be lost there too.
#[tokio::test]
async fn an_unanswered_open_ends_only_with_the_queue_of_its_lane() {
    let target_key = key([0xE1, 0x0D]);
    let (opens, mut commands) = mpsc::channel::<LaneOpenReply>(LANE_QUEUE);
    let (stop, _stopped) = watch::channel(false);
    let handle = LaneHandle::new(opens, stop, None, crate::ConnectionObserver::ended(), None);
    let (peer, _lane) = peer_with_lane([0xE1, 0x0E], target_key, handle);
    let target = PeerTarget::direct(target_key, SocketAddr::from(([127, 0, 0, 1], 1)));
    let mut connect = pin!(peer.connect(target));
    assert!(futures::poll!(connect.as_mut()).is_pending());
    drop(commands.try_recv().expect("the open is queued"));
    assert!(futures::poll!(connect.as_mut()).is_pending());
    drop(commands);
    assert!(matches!(
        connect.await,
        Err(SdkError::Peer(PeerError::PeerDown))
    ));
}

#[tokio::test]
async fn wait_reports_a_panicked_lane_task() {
    let target = key([0xE1, 0x0B]);
    let (opens, _commands) = mpsc::channel::<LaneOpenReply>(LANE_QUEUE);
    let (stop, _stopped) = watch::channel(false);
    let handle = LaneHandle::new(opens, stop, None, crate::ConnectionObserver::ended(), None);
    let (mut peer, lane) = peer_with_lane([0xE1, 0x0C], target, handle);
    let lane_task = tokio::spawn(async { panic!("lane task regression seam") });
    lane.join
        .lock()
        .expect("the lane join lock")
        .replace(LaneEnd::Task(lane_task));

    assert!(matches!(
        peer.wait().await,
        Err(SdkError::Forward(ForwardError::TaskFailure))
    ));
}

#[tokio::test]
async fn all_actions_end_promptly_after_peer_stop_even_with_an_open_action_queue() {
    use crate::ConnectionActionError::{Ended, InvalidReason};
    use crate::startup::facade::StreamPath;
    use std::time::Duration;
    use tokio::time::timeout;

    let target = key([0xE1, 0x09]);
    let (opens, _commands) = mpsc::channel::<LaneOpenReply>(LANE_QUEUE);
    let (stop, _stopped) = watch::channel(false);
    let (actions, mut inbox) = mpsc::channel(1);
    let mut handle = LaneHandle::new(opens, stop, None, crate::ConnectionObserver::ended(), None);
    handle.actions = Some(LaneActions::Attached(actions));
    let (mut peer, _lane) = peer_with_lane([0xE1, 0x08], target, handle);
    // The offline fixture has no Server, so it is over.
    assert!(matches!(peer.wait().await, Err(SdkError::Closed)));

    timeout(Duration::from_secs(1), async {
        assert_eq!(peer.try_direct(target).await, Err(Ended));
        assert_eq!(peer.prefer(target, StreamPath::Native).await, Err(Ended));
        assert_eq!(peer.prefer_automatic(target).await, Err(Ended));
        assert_eq!(peer.close(target, &" ".repeat(64)).await, Err(Ended));
        for invalid in ["x".repeat(65), "line\n".into(), "é".into()] {
            assert_eq!(peer.close(target, &invalid).await, Err(InvalidReason));
        }
    })
    .await
    .expect("ended actions must not wait for a lane reply");
    assert!(matches!(
        inbox.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}
