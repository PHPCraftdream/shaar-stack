use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use tokio::sync::{Semaphore, mpsc, watch};

use super::{Peer, PeerTarget};
use crate::identity::{Identity, PeerKey};
use crate::network::ForwardError;
use crate::startup::facade::SdkError;
use crate::startup::facade::server::lane::{LANE_QUEUE, Lane, LaneHandle, Lanes};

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

#[tokio::test]
async fn connect_rechecks_delivered_reply_against_captured_generation() {
    let target_key = key([0xE1, 0x03]);
    let denied = Arc::new(AtomicBool::new(false));
    let (opens, mut commands) = mpsc::channel(LANE_QUEUE);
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
        .expect("connect queued its lane request");

    // Replace the map's current handle while this caller still awaits the original reply.
    let (replacement_opens, _replacement_commands) = mpsc::channel(LANE_QUEUE);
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
    let (opens, mut commands) = mpsc::channel(LANE_QUEUE);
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
        .expect("connect queued its lane request");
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
    let (opens, mut commands) = mpsc::channel(LANE_QUEUE);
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
        .expect("connect queued its lane request");
    reply
        .send(Err(SdkError::Forward(ForwardError::TargetUnavailable)))
        .expect("the outer caller remains waiting");
    assert!(matches!(
        connect.await,
        Err(SdkError::Forward(ForwardError::TargetUnavailable))
    ));
}

#[tokio::test]
async fn all_actions_end_promptly_after_peer_wait_even_with_an_open_action_queue() {
    use crate::ConnectionActionError::{Ended, InvalidReason};
    use crate::startup::facade::StreamPath;
    use std::time::Duration;
    use tokio::time::timeout;

    let target = key([0xE1, 0x09]);
    let (opens, _commands) = mpsc::channel(LANE_QUEUE);
    let (stop, _stopped) = watch::channel(false);
    let (actions, mut inbox) = mpsc::channel(1);
    let mut handle = LaneHandle::new(opens, stop, None, crate::ConnectionObserver::ended(), None);
    handle.actions = Some(actions);
    let (mut peer, _lane) = peer_with_lane([0xE1, 0x08], target, handle);
    // The offline fixture has no Server to join, but wait still stops every lane.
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
