//! The destination lanes of a messenger peer: one lazily built lane per
//! distinct destination key, driven by one control task with a bounded open
//! queue and a separate stop signal.
//!
//! A Direct lane whose Client role ended on its own (the destination went
//! away) clears its handle and answers [`PeerError::PeerDown`] to the open
//! and every queued one (a session closed as denied answers
//! [`NetworkError::AccessDenied`] instead); the next open rebuilds the lane,
//! so a destination that returns under the same key is reachable again. A key-only (attached)
//! lane needs no rebuild because its role dials a lost path again, at the latest
//! at the next open; its errors stay forwarding errors. A stop request of the
//! Server, also one through its control, ends every lane as a stop of the Peer
//! does.
//!
//! A lane leaves the map in two ways: `Peer::forget` retires and joins it, or
//! the last [`Claim`] of a lane that never got a handle or task drops it.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::Poll;
use std::time::Duration;

use iroh_base::EndpointId;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::{JoinError, JoinHandle};
use tokio::time::Instant;

use super::attached::AttachedClient;
use crate::identity::Identity;
use crate::native_discovery::runtime::owner::{LOOKUP_BOUND, ResolvedAddresses, RuntimeError};
use crate::network::{ForwardError, NetworkError};
use crate::startup::facade::{Client, Network, OpenedStream, PeerKey, RunningClient, SdkError};
use crate::startup::resources::SharedResources;

/// The first and the longest pause before a held resolver is asked again.
const BUSY_PAUSE: Duration = Duration::from_millis(20);
const BUSY_PAUSE_CAP: Duration = Duration::from_millis(500);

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
    /// The Peer already holds as many distinct destination Clients as its limit.
    LimitReached {
        /// The limit this Peer was started with.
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
pub(super) struct Lanes {
    pub(super) by_key: HashMap<PeerKey, Arc<Lane>>,
    pub(super) order: Vec<Arc<Lane>>,
    /// The most destinations `by_key` takes.
    pub(super) limit: usize,
}

impl Lanes {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            by_key: HashMap::new(),
            order: Vec::new(),
            limit,
        }
    }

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
/// peer's close, its access denial or a lost path. An attached role re-dials
/// lazily, so only its `Closed` ends the lane; a stream failure never does.
fn session_gone(direct: bool, error: &SdkError) -> bool {
    match error {
        SdkError::Closed => true,
        SdkError::Forward(
            ForwardError::PeerClosed | ForwardError::PathUnavailable | ForwardError::AccessDenied,
        ) => direct,
        _ => false,
    }
}

/// The answer to the opens of an ended lane, given the error of the open that found
/// it gone and the joined client outcome: a Direct lane keeps the typed denial that
/// the open or its role heard and otherwise reports the destination down; an
/// attached lane reports `Closed`.
fn gone_error(direct: bool, found: &SdkError, joined: &Result<(), SdkError>) -> SdkError {
    // The stop of the client can win over its role's own report of the denial.
    if direct && matches!(found, SdkError::Forward(ForwardError::AccessDenied)) {
        return SdkError::Network(NetworkError::AccessDenied);
    }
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

/// The error of an open whose lane handle vanished: a lane `cut` by a stopping
/// Peer or by `forget` answers [`SdkError::Closed`]; otherwise a Direct
/// destination is reported down and a key-only destination stays
/// [`SdkError::Closed`].
pub(super) fn unavailable_lane(cut: bool, direct: bool) -> SdkError {
    if !cut && direct {
        SdkError::Peer(PeerError::PeerDown)
    } else {
        SdkError::Closed
    }
}

/// Builds and starts one Direct Client with a clone of the Peer identity. A stop
/// request of the Server cuts the start short with [`SdkError::Closed`].
/// cancel-safe: NO — as `Client::start`.
pub(super) async fn start_client(
    identity: &Identity,
    key: PeerKey,
    address: SocketAddr,
    server_stopped: watch::Receiver<bool>,
) -> Result<RunningClient, SdkError> {
    let client = Client::builder(identity.clone(), key)
        .server_address(address)
        .network(Network::Direct)
        .build()?;
    unless_stopped(server_stopped, client.start()).await?
}

/// What `work` gave, or [`SdkError::Closed`] once a stop of the Server is requested, also
/// one that arrived as `work` ended. A stop drops `work`.
pub(super) async fn unless_stopped<T>(
    mut server_stopped: watch::Receiver<bool>,
    work: impl Future<Output = T>,
) -> Result<T, SdkError> {
    let done = tokio::select! {
        biased;
        () = stop_requested(&mut server_stopped) => return Err(SdkError::Closed),
        done = work => done,
    };
    if *server_stopped.borrow() {
        return Err(SdkError::Closed);
    }
    Ok(done)
}

/// One record lookup of a Peer within the lookup bound. The lookups of one Peer take turns
/// in the order they asked, since its Server's composition resolves one key at a time. A
/// resolver that is still held (a dropped lookup winding down) is asked again until the
/// bound ends. cancel-safe: NO — a dropped lookup is abandoned; its turn is freed.
pub(super) async fn lookup(
    turn: &Semaphore,
    resources: &SharedResources,
    key: EndpointId,
    fresh: bool,
) -> Result<ResolvedAddresses, RuntimeError> {
    // The turn is never closed.
    let _turn = turn.acquire().await.map_err(|_| RuntimeError::Closed)?;
    let deadline = Instant::now() + LOOKUP_BOUND;
    while_busy(deadline, || resources.resolve_until(key, fresh, deadline)).await
}

/// Asks `resolve` again while it answers that the resolver is busy, until `deadline`.
async fn while_busy<T, Fut>(
    deadline: Instant,
    mut resolve: impl FnMut() -> Fut,
) -> Result<T, RuntimeError>
where
    Fut: Future<Output = Result<T, RuntimeError>>,
{
    let mut pause = BUSY_PAUSE;
    loop {
        match resolve().await {
            Err(RuntimeError::ResolveBusy) if Instant::now() + pause < deadline => {
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(BUSY_PAUSE_CAP);
            }
            answer => return answer,
        }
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

/// What `open` gave, or `None` once its caller has given up, which drops `open`.
async fn wanted<T, R>(reply: &mut oneshot::Sender<T>, open: impl Future<Output = R>) -> Option<R> {
    tokio::select! {
        biased;
        () = reply.closed() => None,
        outcome = open => Some(outcome),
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
        let Some(mut reply) = command else { break };
        // A caller that gave up while its open waited costs nothing.
        if reply.is_closed() {
            continue;
        }
        let outcome = tokio::select! {
            biased;
            () = either_stop(&mut stopped, &mut server_stopped) => {
                let _ = reply.send(Err(SdkError::Closed));
                break;
            }
            outcome = wanted(&mut reply, client.open()) => outcome,
        };
        let Some(outcome) = outcome else { continue };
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
                let _ = reply.send(Err(gone_error(direct, &error, &joined)));
                while let Ok(queued) = commands.try_recv() {
                    let _ = queued.send(Err(gone_error(direct, &error, &joined)));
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
    use std::cell::Cell;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::oneshot;
    use tokio::time::Instant;

    use super::{gone_error, peer_down, session_gone, wanted, while_busy};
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
}
