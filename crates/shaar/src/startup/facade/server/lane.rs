//! The destination lanes of a messenger peer: one lazily built lane per
//! distinct destination key, driven by one control task with a bounded open
//! queue and a separate stop signal.
//!
//! A Direct lane whose Client role ended on its own (the destination went
//! away) clears its handle and answers [`PeerError::PeerDown`] to the open
//! and every queued one; the next open rebuilds the lane, so a destination
//! that returns under the same key is reachable again. A key-only (attached)
//! lane needs no rebuild because its role dials a lost path again, at the latest
//! at the next open; its errors stay forwarding errors. A stop request of the
//! Server, also one through its control, ends every lane as a stop of the Peer
//! does.
//!
//! A lane leaves the map in two ways: `Peer::forget` retires and joins it, or
//! the last [`Claim`] of a lane that never got a handle or task drops it.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::Poll;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{JoinError, JoinHandle};

use super::attached::AttachedClient;
use crate::identity::Identity;
use crate::network::{ForwardError, NetworkError};
use crate::startup::facade::{Client, Network, OpenedStream, PeerKey, RunningClient, SdkError};

/// The most Open commands one lane queues before a later `connect` waits for
/// room. The queue is bounded so pending opens of one destination cannot grow
/// without limit; the stop signal is separate, so a full queue never delays
/// `Peer::request_stop`.
pub(super) const LANE_QUEUE: usize = 8;

/// Why a [`Peer`](super::Peer) refused a connect or could not resolve a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerError {
    /// A Direct Peer has no Mainline lookup for [`Peer::resolve`](super::Peer::resolve).
    NotComposed,
    /// The looked-up key has no published address record.
    NotFound,
    /// The address record lookup ended without an answer.
    LookupFailed,
    /// The destination peer could not be reached by this open.
    PeerDown,
    /// The Peer already holds [`MAX_PEERS`](super::MAX_PEERS) distinct destination Clients.
    LimitReached {
        /// The bound that was reached; always [`MAX_PEERS`](super::MAX_PEERS).
        limit: usize,
    },
}

impl fmt::Display for PeerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotComposed => f.write_str("a Direct Peer has no Mainline lookup"),
            Self::NotFound => f.write_str("no address record was found for the key"),
            Self::LookupFailed => f.write_str("the address record lookup failed"),
            Self::PeerDown => f.write_str("the destination peer could not be reached"),
            Self::LimitReached { limit } => {
                write!(
                    f,
                    "the Peer holds at most {limit} distinct destination Clients"
                )
            }
        }
    }
}

impl std::error::Error for PeerError {}

/// The registered destinations of a Peer, in registration order.
#[derive(Default)]
pub(super) struct Lanes {
    pub(super) by_key: HashMap<PeerKey, Arc<Lane>>,
    pub(super) order: Vec<Arc<Lane>>,
}

impl Lanes {
    /// Drops `lane` from both maps, only while `key` still maps to that lane.
    fn remove(&mut self, key: PeerKey, lane: &Arc<Lane>) {
        if self
            .by_key
            .get(&key)
            .is_some_and(|held| Arc::ptr_eq(held, lane))
        {
            self.by_key.remove(&key);
            self.order
                .retain(|registered| !Arc::ptr_eq(registered, lane));
        }
    }
}

/// One `connect` or `forget` call's hold of a registered lane. Both keep their
/// clone only here, so the last call to leave a lane without a handle or task
/// frees its slot, also when that call is dropped at an await.
pub(super) struct Claim<'a> {
    lanes: &'a Mutex<Lanes>,
    key: PeerKey,
    /// `Some` until the drop.
    lane: Option<Arc<Lane>>,
}

impl<'a> Claim<'a> {
    /// Takes over `lane`, the clone just read from `lanes` for `key`.
    pub(super) fn new(lanes: &'a Mutex<Lanes>, key: PeerKey, lane: Arc<Lane>) -> Self {
        Self {
            lanes,
            key,
            lane: Some(lane),
        }
    }

    pub(super) fn lane(&self) -> &Arc<Lane> {
        self.lane.as_ref().expect("a claim holds its lane")
    }

    /// Frees the slot, unless the key already maps to another lane.
    pub(super) fn remove(&self) {
        self.lanes
            .lock()
            .expect("the peer lane map lock")
            .remove(self.key, self.lane());
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        let mut lanes = self.lanes.lock().unwrap_or_else(PoisonError::into_inner);
        // Declared after the guard, so this clone is released under the map
        // lock: two calls leaving together cannot both count each other.
        let Some(lane) = self.lane.take() else {
            return;
        };
        // Three holders: the two map entries and this claim.
        if Arc::strong_count(&lane) == 3 && lane.unused() {
            lanes.remove(self.key, &lane);
        }
    }
}

/// One destination: its built lane handle, the lock serializing builds and
/// retirement, the join of the lane task that owns the mutable Client handle,
/// the retirement mark and the test-only successful-build counter.
pub(super) struct Lane {
    handle: Mutex<Option<LaneHandle>>,
    pub(super) starting: tokio::sync::Mutex<()>,
    retired: AtomicBool,
    pub(super) join: Mutex<Option<JoinHandle<Result<(), SdkError>>>>,
    #[cfg(test)]
    pub(super) builds: std::sync::atomic::AtomicUsize,
}

/// The two per-lane signals of one started destination: the bounded open queue
/// and the stop signal that never travels through that queue.
#[derive(Clone)]
pub(super) struct LaneHandle {
    pub(super) opens: mpsc::Sender<OpenReply>,
    pub(super) stop: watch::Sender<bool>,
}

/// One queued open: the caller's answer channel.
pub(super) type OpenReply = oneshot::Sender<Result<OpenedStream, SdkError>>;

/// One destination lane's running client: a Direct Client or the live
/// Server's attached Client role for a key-only destination.
pub(super) enum LaneClient {
    Direct(RunningClient),
    Attached(AttachedClient),
}

impl LaneClient {
    async fn open(&mut self) -> Result<OpenedStream, SdkError> {
        match self {
            Self::Direct(client) => RunningClient::connect_with_path(client).await,
            Self::Attached(client) => AttachedClient::open(client).await,
        }
    }

    fn request_stop(&mut self) {
        match self {
            Self::Direct(client) => RunningClient::request_stop(client),
            Self::Attached(client) => AttachedClient::request_stop(client),
        }
    }

    async fn wait(&mut self) -> Result<(), SdkError> {
        match self {
            Self::Direct(client) => RunningClient::wait(client).await,
            Self::Attached(client) => AttachedClient::wait(client).await,
        }
    }
}

impl Lane {
    pub(super) fn new() -> Self {
        Self {
            handle: Mutex::new(None),
            starting: tokio::sync::Mutex::new(()),
            retired: AtomicBool::new(false),
            join: Mutex::new(None),
            #[cfg(test)]
            builds: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// The currently installed lane handle, cloned under the handle lock.
    pub(super) fn current(&self) -> Option<LaneHandle> {
        self.handle
            .lock()
            .expect("the peer lane handle lock")
            .clone()
    }

    /// Installs a freshly built lane handle, replacing any old one.
    pub(super) fn install(&self, handle: LaneHandle) {
        *self.handle.lock().expect("the peer lane handle lock") = Some(handle);
    }

    /// Asks the installed lane task, if any, to stop.
    pub(super) fn stop(&self) {
        if let Some(handle) = self.current() {
            let _ = handle.stop.send(true);
        }
    }

    /// Marks the lane as forgotten and asks its task to stop. No new open uses
    /// it; a builder that installs a handle later must see the mark and stop it.
    pub(super) fn retire(&self) {
        self.retired.store(true, Ordering::SeqCst);
        self.stop();
    }

    pub(super) fn is_retired(&self) -> bool {
        self.retired.load(Ordering::SeqCst)
    }

    /// Whether the lane has neither a handle nor a task.
    fn unused(&self) -> bool {
        self.current().is_none() && self.join.lock().expect("the peer lane join lock").is_none()
    }

    /// Joins the lane task, if any, in place: the join handle leaves the lane
    /// only once the task has ended, so a cancelled caller leaves it for the
    /// next one. A join handle keeps one waker: call this only while holding
    /// `starting`. cancel-safe: YES.
    pub(super) async fn joined(&self) -> Result<(), JoinError> {
        std::future::poll_fn(|cx| {
            let mut slot = self.join.lock().expect("the peer lane join lock");
            let Some(join) = slot.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            let ended = std::task::ready!(Pin::new(join).poll(cx));
            *slot = None;
            Poll::Ready(ended.map(drop))
        })
        .await
    }
}

/// Whether a Direct-lane failure means the destination did not answer: only
/// the timeout, connection, handshake and native-path network failures.
/// Denials, key mismatches, a full pool, `Closed`, forwarding failures (an
/// attached role's errors included) and Peer or setup errors stay as they are.
pub(super) fn peer_down(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Network(
            NetworkError::Deadline
                | NetworkError::Connect { .. }
                | NetworkError::Handshake { .. }
                | NetworkError::NativePath { .. }
        )
    )
}

/// Whether an open error means the lane's client can no longer serve: its role
/// ended (`Closed`) and, for a Direct lane whose single session is gone, the
/// peer's close or a lost path. An attached role re-dials lazily, so only its
/// `Closed` ends the lane; a refusal or a stream failure never does.
fn session_gone(direct: bool, error: &SdkError) -> bool {
    match error {
        SdkError::Closed => true,
        SdkError::Forward(ForwardError::PeerClosed | ForwardError::PathUnavailable) => direct,
        _ => false,
    }
}

/// The answer to the opens of an ended lane, given the joined client outcome:
/// a Direct lane keeps its role's typed denial and otherwise reports the
/// destination down; an attached lane reports `Closed`.
fn gone_error(direct: bool, joined: &Result<(), SdkError>) -> SdkError {
    match joined {
        Err(SdkError::Network(NetworkError::AccessDenied)) if direct => {
            SdkError::Network(NetworkError::AccessDenied)
        }
        Err(SdkError::Network(NetworkError::PeerMismatch)) if direct => {
            SdkError::Network(NetworkError::PeerMismatch)
        }
        _ if direct => SdkError::Peer(PeerError::PeerDown),
        _ => SdkError::Closed,
    }
}

/// Builds and starts one Direct Client with a clone of the Peer identity. A stop
/// request of the Server cuts the start short with [`SdkError::Closed`].
/// cancel-safe: NO — as `Client::start`.
pub(super) async fn start_client(
    identity: &Identity,
    key: PeerKey,
    address: SocketAddr,
    mut server_stopped: watch::Receiver<bool>,
) -> Result<RunningClient, SdkError> {
    let client = Client::builder(identity.clone(), key)
        .server_address(address)
        .network(Network::Direct)
        .build()?;
    tokio::select! {
        biased;
        () = stop_requested(&mut server_stopped) => Err(SdkError::Closed),
        started = client.start() => started,
    }
}

/// Resolves once the lane is asked to stop, or when the Peer is dropped.
async fn stop_requested(stopped: &mut watch::Receiver<bool>) {
    if !*stopped.borrow_and_update() {
        let _ = stopped.changed().await;
    }
}

/// Resolves once the lane or its Server is asked to stop.
async fn either_stop(lane: &mut watch::Receiver<bool>, server: &mut watch::Receiver<bool>) {
    tokio::select! {
        () = stop_requested(lane) => {}
        () = stop_requested(server) => {}
    }
}

/// Owns one started destination client: opens streams in arrival order, answers
/// every queued open, stops on the lane stop signal or a stop request of the
/// Server, clears the lane handle when the client role ended on its own, and
/// joins the client.
pub(super) async fn run_lane(
    mut client: LaneClient,
    mut commands: mpsc::Receiver<OpenReply>,
    mut stopped: watch::Receiver<bool>,
    mut server_stopped: watch::Receiver<bool>,
    lane: Weak<Lane>,
) -> Result<(), SdkError> {
    let direct = matches!(&client, LaneClient::Direct(_));
    loop {
        let command = tokio::select! {
            biased;
            () = either_stop(&mut stopped, &mut server_stopped) => break,
            command = commands.recv() => command,
        };
        let Some(reply) = command else { break };
        let outcome = tokio::select! {
            biased;
            () = either_stop(&mut stopped, &mut server_stopped) => {
                let _ = reply.send(Err(SdkError::Closed));
                break;
            }
            outcome = client.open() => outcome,
        };
        match outcome {
            Ok(opened) => {
                let _ = reply.send(Ok(opened));
            }
            Err(error) if session_gone(direct, &error) => {
                // The client role or its session ended on its own: the lane is dead.
                // The client is joined first, so its outcome (a denial) types the
                // answers and the next build never overlaps this wind-down.
                if let Some(lane) = lane.upgrade() {
                    *lane.handle.lock().expect("the peer lane handle lock") = None;
                }
                client.request_stop();
                let joined = client.wait().await;
                let _ = reply.send(Err(gone_error(direct, &joined)));
                while let Ok(queued) = commands.try_recv() {
                    let _ = queued.send(Err(gone_error(direct, &joined)));
                }
                return joined;
            }
            Err(error) => {
                let _ = reply.send(Err(error));
            }
        }
    }
    client.request_stop();
    client.wait().await
}

#[cfg(test)]
mod tests {
    use super::{gone_error, peer_down, session_gone};
    use crate::network::{FailureKind, ForwardError, NetworkError};
    use crate::startup::facade::{PeerError, SdkError};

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
        assert!(matches!(
            gone_error(true, &denied),
            SdkError::Network(NetworkError::AccessDenied)
        ));
        assert!(matches!(
            gone_error(true, &mismatch),
            SdkError::Network(NetworkError::PeerMismatch)
        ));
        assert!(matches!(
            gone_error(true, &ended),
            SdkError::Peer(PeerError::PeerDown)
        ));
        assert!(matches!(
            gone_error(true, &Ok(())),
            SdkError::Peer(PeerError::PeerDown)
        ));
        assert!(matches!(gone_error(false, &denied), SdkError::Closed));
        assert!(matches!(gone_error(false, &Ok(())), SdkError::Closed));
    }

    #[test]
    fn only_a_gone_session_ends_a_lane_and_only_a_direct_lane_loses_it_to_the_peer() {
        let closed = SdkError::Closed;
        let peer_closed = SdkError::Forward(ForwardError::PeerClosed);
        let path = SdkError::Forward(ForwardError::PathUnavailable);
        for (direct, error, expected) in [
            (true, &closed, true),
            (false, &closed, true),
            (true, &peer_closed, true),
            (true, &path, true),
            (false, &peer_closed, false),
            (false, &path, false),
        ] {
            assert_eq!(session_gone(direct, error), expected, "{direct} {error:?}");
        }
        for error in [
            SdkError::Forward(ForwardError::Deadline),
            SdkError::Forward(ForwardError::AccessDenied),
            SdkError::Forward(ForwardError::LimitReached),
            SdkError::Forward(ForwardError::StreamReset),
            SdkError::Peer(PeerError::NotFound),
        ] {
            assert!(!session_gone(true, &error), "{error:?} keeps the lane");
        }
    }
}
