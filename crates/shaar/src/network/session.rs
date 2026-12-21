use std::fmt;

use futures::Stream;
use iroh::endpoint::{Connection, ConnectionError, VarInt};

use super::{AdmissionPermit, AdmissionSlots, NetworkError};
use crate::identity::PeerKey;

pub(crate) const ACCESS_DENIED: u32 = 1;

/// Where a Session came from: the local endpoint key and the exact admission
/// pool (Arc allocation identity) that accepted it. Built only by the network
/// constructors at the real accept/connect sites; no public constructor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Origin {
    pub(crate) local: PeerKey,
    pub(crate) pool: usize,
}

impl Origin {
    /// The unforgeable token of one admission pool: the allocation address of
    /// its wrapped slot semaphore `Arc`. Two handles of one Server share the
    /// same pool, so they share one token; every distinct pool has a distinct
    /// token.
    pub(crate) fn pool_token(slots: &AdmissionSlots) -> usize {
        slots.pool_token()
    }

    /// The origin of a session that `local` accepted over the pool `slots`.
    pub(crate) fn new(local: PeerKey, slots: &AdmissionSlots) -> Self {
        Self {
            local,
            pool: Self::pool_token(slots),
        }
    }
}

/// Fully handshaken peer. Not Clone; drop requests immediate close, not async drain.
/// The endpoint owns the separate drain/UDP shutdown boundary.
pub struct Session {
    pub(super) connection: Connection,
    pub(super) streams: tokio::sync::Semaphore,
    pub(super) _admission: AdmissionPermit,
    /// Set only by the hit endpoint: its one custom path is the direct path of the session.
    pub(super) direct_custom: bool,
    /// When a hit session was established; `None` for every other session.
    pub(super) established: Option<std::time::Instant>,
    /// Set only by the handover: the hit endpoint lives and ends with its session, because iroh
    /// ends an endpoint that is dropped without a close and the socket of the hit with it.
    pub(super) owner: Option<super::admission::hit::HitEndpoint>,
    /// Set only by the hit sink: the handover that made the session, so that a resume can make
    /// another over the same socket (leaf RESUME-1).
    pub(super) resume: Option<std::sync::Arc<super::Handover>>,
    /// Which local endpoint key and exact admission pool accepted this session;
    /// set only by the network constructors, read by the Server ingress.
    pub(super) origin: Option<Origin>,
}

impl Session {
    pub fn peer_id(&self) -> PeerKey {
        PeerKey::from_iroh(self.connection.remote_id())
    }

    /// The local Server provenance of this session: `None` only for a session
    /// whose constructor did not record it.
    pub(crate) fn accepted_by(&self) -> Option<Origin> {
        self.origin
    }

    /// How long ago a hit session was established; `None` for every other session.
    pub(crate) fn established_age(&self) -> Option<std::time::Duration> {
        self.established.map(|at| at.elapsed())
    }

    /// What a resume keeps of a hit session (leaf RESUME-1): its socket and the peer's endpoint,
    /// read while the session lives, since its end closes the endpoint; `None` for every other
    /// session.
    pub(crate) fn hit_resume(&self) -> Option<super::admission::hit::HitResume> {
        let handover = self.resume.as_ref()?;
        self.owner.as_ref()?.resume(std::sync::Arc::clone(handover))
    }

    /// How long the hit path of a hit session was silent (leaf SILENCE-1); `None` for every other
    /// session.
    pub(crate) fn hit_silence(&self) -> Option<shaar_p2p::HitSilence> {
        self.owner
            .as_ref()
            .map(super::admission::hit::HitEndpoint::silence)
    }

    /// Whether the connection has not been closed, by either side or by a failure.
    pub(crate) fn is_open(&self) -> bool {
        self.connection.close_reason().is_none()
    }

    /// Typed token for the end of the link (leaf LOST-1): why the connection closed, or
    /// `paths-gone` while it is still open and no eligible path is left.
    pub(crate) fn loss_token(&self) -> &'static str {
        loss_token(self.connection.close_reason().as_ref())
    }

    /// Whether a path carries the payload of a direct route: an IP path that passes the policy,
    /// or the custom path of a hit session; every other custom path is signaling only.
    fn eligible(&self, address: &iroh_base::TransportAddr) -> bool {
        match address {
            iroh_base::TransportAddr::Ip(address) => super::admission::native_ip(address.ip()),
            iroh_base::TransportAddr::Custom(_) => self.direct_custom,
            _ => false,
        }
    }

    /// Requests immediate connection close and releases the session admission slot.
    /// This does not mean protocol Drained; endpoint metadata remains separately capped.
    pub fn close(self) {
        drop(self);
    }

    /// Refuses this admitted session with the same QUIC application close code
    /// and empty reason an unknown key gets at the endpoint, then releases it.
    /// The transport close is idempotent, so the Drop close does not replace the
    /// access-denied code.
    pub(crate) fn deny(self) {
        self.connection.close(VarInt::from_u32(ACCESS_DENIED), b"");
    }

    /// Waits for an eligible Native path before a negotiated session is published as Native.
    /// cancel-safe: YES — the subscription borrows the Session and replays current state.
    pub(crate) async fn native_ready(&self) -> Result<(), NetworkError> {
        let mut paths = self.connection.paths_stream();
        while let Some(snapshot) =
            std::future::poll_fn(|cx| std::pin::Pin::new(&mut paths).poll_next(cx)).await
        {
            if self.connection.close_reason().is_some() {
                return Err(NetworkError::Closed);
            }
            if snapshot
                .iter()
                .any(|path| self.eligible(path.remote_addr()))
            {
                return Ok(());
            }
        }
        Err(NetworkError::Closed)
    }

    /// Test-only deterministic stand-in for a loss of the path (leaf RESUME-2 cases): makes the
    /// custom path of a hit session ineligible while the connection stays live, so the very next
    /// `native_lost` resolves without a wait and `lost` runs against a declared loss. A real
    /// loss of the path is only provoked live; no timing is weakened here.
    #[cfg(test)]
    pub(crate) fn declare_custom_path_lost_for_tests(&mut self) {
        self.direct_custom = false;
    }

    /// Test-only peer close that does not drop the session: requests an application close
    /// (code 0) while the hit endpoint and its socket are still attached, so the close frame
    /// really travels — dropping a hit session detaches the socket first and cannot be trusted
    /// to put the close on the wire.
    #[cfg(test)]
    pub(crate) fn request_peer_close_for_tests(&self) {
        self.connection.close(VarInt::from_u32(0), b"");
    }

    /// Test-only application echo over raw QUIC streams (the `handover_tests::echo` pattern):
    /// `self` opens one bidirectional stream and `peer` answers it. The exchange finishes before
    /// this returns and leaves no serving task behind, so a later loss is observed on a quiet
    /// session.
    #[cfg(test)]
    pub(crate) async fn echo_bi_for_tests(&self, peer: &Session, payload: &[u8]) {
        let asking = async {
            let (mut send, mut receive) = self.connection.open_bi().await.expect("stream opens");
            send.write_all(payload).await.expect("echo ask writes");
            send.finish().expect("echo ask finishes");
            receive
                .read_to_end(64 * 1024)
                .await
                .expect("echo ask reads")
        };
        let answering = async {
            let (mut send, mut receive) = peer.connection.accept_bi().await.expect("echo answers");
            let got = receive
                .read_to_end(64 * 1024)
                .await
                .expect("echo answers reads");
            send.write_all(&got).await.expect("echo answers writes");
            send.finish().expect("echo answers finishes");
            got
        };
        let (echoed, got) = tokio::join!(asking, answering);
        assert_eq!(got, payload);
        assert_eq!(echoed, payload);
    }

    /// Observes loss of every eligible Native payload path, not signaling health.
    /// cancel-safe: YES — a fresh subscription replays current state before waiting.
    pub(crate) async fn native_lost(&self) {
        let mut paths = self.connection.paths_stream();
        while let Some(snapshot) =
            std::future::poll_fn(|cx| std::pin::Pin::new(&mut paths).poll_next(cx)).await
        {
            if !snapshot
                .iter()
                .any(|path| self.eligible(path.remote_addr()))
            {
                return;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn test_connection_observer(&self) -> Connection {
        self.connection.clone()
    }

    /// Observes connection closure, not protocol drain.
    /// cancel-safe: yes — dropping the observer does not close or consume the session.
    pub async fn closed(&self) -> NetworkError {
        match self.connection.closed().await {
            ConnectionError::ApplicationClosed(reason)
                if reason.error_code == VarInt::from_u32(ACCESS_DENIED) =>
            {
                NetworkError::AccessDenied
            }
            _ => NetworkError::Closed,
        }
    }
}

fn loss_token(reason: Option<&ConnectionError>) -> &'static str {
    match reason {
        None => "paths-gone",
        Some(ConnectionError::ApplicationClosed(_)) => "peer-closed",
        Some(ConnectionError::ConnectionClosed(_)) => "transport-closed",
        Some(ConnectionError::TimedOut) => "timed-out",
        Some(ConnectionError::Reset) => "reset",
        Some(ConnectionError::LocallyClosed) => "local",
        Some(_) => "other",
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close(VarInt::from_u32(0), b"");
        // After the close, so that its frame goes out before the endpoint drains and lets go of
        // the hit socket; with no runtime left the endpoint is simply dropped.
        if let Some(owner) = self.owner.take() {
            owner.close_in_background();
        }
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("peer", &self.peer_id())
            .finish_non_exhaustive()
    }
}

/// Per-role cleanup facility for detached session-close futures.
///
/// A `Session` dropped inside a role runtime detaches its endpoint drain, and
/// nothing joined it: a role runtime torn down right after the role future
/// ends could cancel the close while the joined shutdown is acknowledged.
/// This module gives every role thread one role-owned queue for such close
/// futures. Registration is synchronous and never blocks a `Drop`; the
/// role runtime drains the queue to completion before its role thread exits,
/// so the joined teardown acknowledgement always follows the drained closes.
/// The queue holds at most `MAX_QUEUED` closes: beyond that `submit` hands the
/// future back and the caller's detached fallback takes over, so a long-lived
/// role cannot accumulate close futures without bound.
///
/// Scope: only threads running under a role context can register. The role
/// context is entered (never permanently installed): the composite role
/// context scopes the queue around each role poll and blocking closure and
/// restores the previous thread value afterward, so two interleaved roles
/// never share one TLS slot. A drop on a foreign thread or outside any role
/// scope still falls back to the runtime-handle spawn or the plain endpoint
/// drop, exactly as before.
pub(crate) mod cleanup {
    use std::cell::RefCell;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};

    use tokio::sync::oneshot;

    /// Outstanding closes one role may queue for its drain.
    const MAX_QUEUED: usize = 256;

    type CloseFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

    /// The state of one role's queue under a single lock: the pending closes,
    /// the live wrapped activity (descendants and blocking closures carrying
    /// this queue), and the quiescence waiters. Holding all three under one
    /// lock makes the last lease drop and the waiter release atomic, so a
    /// quiescence wait can never miss its wakeup and never owns a reset.
    #[derive(Default)]
    struct QueueState {
        pending: Vec<CloseFuture>,
        /// Live wrapped descendants/blocking closures that carry this queue.
        active: usize,
        /// Registered quiescence waiters; each receives its own oneshot under
        /// the lock, so the last lease drop releases exactly the registered
        /// set (a dropped wait loses nothing, a stale receipt is harmless).
        waiters: Vec<oneshot::Sender<()>>,
    }

    impl QueueState {
        /// Atomically (single queue lock) whether the queue is BOTH drained
        /// and quiescent — no queued close and no live wrapped activity. The
        /// final teardown pass commits on this check: because the emptiness
        /// and the activity count are read under the ONE lock, no close
        /// submission or lease acquisition can slip between the check and a
        /// commit that returns on it.
        fn try_finish_quiescent(&mut self) -> bool {
            self.pending.is_empty() && self.active == 0
        }
    }

    struct QueueInner {
        state: Mutex<QueueState>,
    }

    /// One role's cleanup queue, shared by its composite sink context. Its
    /// activity leases count wrapped work so the role runtime can quiesce
    /// still-running wrapped SDK descendants and blocking closures BEFORE its
    /// final drain and joined acknowledgement: a wrapped child that submits a
    /// cleanup after the main role future ends is still waited out.
    #[derive(Clone)]
    pub(crate) struct Queue(Arc<QueueInner>);

    impl Queue {
        fn lock(&self) -> std::sync::MutexGuard<'_, QueueState> {
            self.0
                .state
                .lock()
                .expect("the cleanup queue is not poisoned")
        }
    }

    thread_local! {
        static ROLE_CLEANUP: RefCell<Option<Queue>> = const { RefCell::new(None) };
    }

    /// Creates the queue one role thread shares with its runtime workers.
    pub(crate) fn new_queue() -> Queue {
        Queue(Arc::new(QueueInner {
            state: Mutex::new(QueueState::default()),
        }))
    }

    /// The queue of the role context entered on this thread, if any.
    pub(crate) fn current() -> Option<Queue> {
        ROLE_CLEANUP.with(|slot| slot.borrow().as_ref().map(Queue::clone))
    }

    /// Enters a role queue on the current thread for one scope; the previous
    /// thread value (including another role's queue) is restored on guard
    /// drop. Two interleaved roles therefore never share one TLS slot.
    pub(crate) fn enter(queue: &Queue) -> CleanupGuard {
        let previous = ROLE_CLEANUP.with(|slot| slot.borrow_mut().replace(queue.clone()));
        CleanupGuard(previous)
    }

    /// Restores the cleanup queue that was active before a role scope.
    pub(crate) struct CleanupGuard(Option<Queue>);

    impl Drop for CleanupGuard {
        fn drop(&mut self) {
            ROLE_CLEANUP.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }

    /// One wrapped-activity lease of a role queue: acquired when a composite
    /// context wraps a future or a blocking closure, released exactly when
    /// the wrapped future or closure is dropped or has run to completion —
    /// including a blocking closure that is dropped before it ever runs, by
    /// the closure's own captured-value destructor. A queue-less lease is
    /// inert (a context without a role queue carries no activity).
    pub(crate) struct ActivityLease(Option<Arc<QueueInner>>);

    /// Acquires one activity lease on `queue`; `None` yields an inert lease.
    pub(crate) fn acquire_lease(queue: Option<&Queue>) -> ActivityLease {
        let Some(queue) = queue else {
            return ActivityLease(None);
        };
        queue.lock().active += 1;
        ActivityLease(Some(Arc::clone(&queue.0)))
    }

    impl Drop for ActivityLease {
        fn drop(&mut self) {
            let Some(inner) = self.0.take() else {
                return;
            };
            let mut state = inner
                .state
                .lock()
                .expect("the cleanup queue is not poisoned");
            state.active -= 1;
            if state.active == 0 {
                // Released under the same lock that admitted the waiters, so
                // no wakeup can be lost and no waiter owns a state reset.
                for waiter in state.waiters.drain(..) {
                    let _ = waiter.send(());
                }
            }
        }
    }

    /// Resolves once no wrapped descendant or blocking closure carries this
    /// queue's role. Cancellation-safe: the emptiness check and the waiter
    /// registration happen under one lock, so a cancelled call can neither
    /// miss a release nor strand the queue's state.
    pub(crate) async fn quiesce(queue: &Queue) {
        let waiter = {
            let mut state = queue.lock();
            if state.active == 0 {
                return;
            }
            let (release, wait) = oneshot::channel::<()>();
            state.waiters.push(release);
            wait
        };
        let _ = waiter.await;
    }

    /// Hands a close future to the role-owned facility on this thread. Returns
    /// `Ok(())` when the future was queued for the role drain, or `Err(future)`
    /// when no role context is installed, handing the future back so the caller's
    /// previous fallbacks stay in charge. Never blocks and never polls the future.
    pub(crate) fn submit(
        future: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), impl Future<Output = ()> + Send + 'static> {
        let queue = current();
        match queue {
            Some(queue) => {
                let mut state = queue.lock();
                if state.pending.len() >= MAX_QUEUED {
                    return Err(future);
                }
                state.pending.push(Box::pin(future));
                Ok(())
            }
            None => Err(future),
        }
    }

    /// The role's final teardown pass: quiesces every still-running wrapped
    /// descendant or blocking closure carrying this queue, then drains the
    /// queued closes to empty — repeating both while the drain's own close
    /// futures create more wrapped work or queue more closes. Returns only
    /// once the queue is empty AND quiescent, so a wrapped child that submits
    /// a cleanup after the main role future ended is still awaited before the
    /// role's joined acknowledgement.
    pub(crate) async fn drain_and_quiesce(queue: Queue) {
        loop {
            // Cancellation-safe: `quiesce` registers its waiter under the
            // queue lock, so a cancelled pass loses no wakeup and owns no
            // state; the next pass re-registers and re-checks from scratch.
            quiesce(&queue).await;
            // ONE lock holds the final quiescence check and the drain: any
            // close submitted concurrently with the check is either inside
            // this drained batch or (its producer still being live wrapped
            // work that `quiesce` above waited out) re-checked next pass.
            // Committing on `try_finish_quiescent` under the same lock means
            // no producer can slip between the check and the return.
            let pending = {
                let mut state = queue.lock();
                if state.try_finish_quiescent() {
                    return;
                }
                std::mem::take(&mut state.pending)
            };
            for future in pending {
                future.await;
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn submit_without_a_role_context_is_rejected() {
            assert!(submit(async {}).is_err());
        }

        #[test]
        fn a_full_queue_hands_the_future_back_to_the_caller() {
            let queue = new_queue();
            let _scope = enter(&queue);
            for _ in 0..MAX_QUEUED {
                assert!(submit(async {}).is_ok());
            }
            assert!(submit(async {}).is_err(), "the bound hands the future back");
            drop(_scope);
            assert!(current().is_none(), "the scope restored the thread");
        }

        #[tokio::test]
        async fn an_entered_scope_restores_the_previous_role_queue() {
            let outer = new_queue();
            let inner = new_queue();
            let (inner_tx, mut inner_rx) = tokio::sync::oneshot::channel::<&'static str>();
            let (outer_tx, mut outer_rx) = tokio::sync::oneshot::channel::<&'static str>();
            let _outer_scope = enter(&outer);
            assert!(submit(async {}).is_ok());
            {
                let _inner_scope = enter(&inner);
                assert!(submit(async {}).is_ok());
                assert!(
                    submit(async move {
                        let _ = inner_tx.send("inner");
                    })
                    .is_ok()
                );
            }
            // The outer role's queue is active again, untouched by the inner
            // scope: two interleaved roles never share one TLS slot. Each
            // queue's own drain runs only its own closes, proven by receipts.
            assert!(submit(async {}).is_ok());
            assert!(
                submit(async move {
                    let _ = outer_tx.send("outer");
                })
                .is_ok()
            );
            drain_and_quiesce(inner.clone()).await;
            drain_and_quiesce(outer).await;
            assert_eq!(inner_rx.try_recv(), Ok("inner"));
            assert_eq!(outer_rx.try_recv(), Ok("outer"));
        }

        #[tokio::test]
        async fn a_quiescence_wait_releases_exactly_when_the_last_lease_drops() {
            use std::task::Poll;

            let queue = new_queue();
            let lease = acquire_lease(Some(&queue));

            // The spawned waiter registers its quiescence waiter on its very
            // first poll — that registration is synchronous and happens under
            // the queue lock BEFORE the await point. It signals both a
            // registration receipt (after the first poll) and a completion
            // receipt (after quiesce resolves). Waiting on the registration
            // receipt — never on time — makes the ordering deterministic:
            // once the receipt has arrived, the queue provably holds the
            // waiter, and quiesce cannot have completed because the waiter is
            // only released inside `ActivityLease::drop`, on the last lease
            // drop.
            // A oneshot receiver has no non-consuming peek, so the
            // nonblocking proof uses a `done` flag set immediately before
            // the completion send: reading it after the registration
            // rendezvous is a time-free check that quiesce has not yet
            // resolved, while the awaited receipt below still proves the
            // last lease drop wakes the waiter.
            let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let done_for_waiter = done.clone();
            let (registered_tx, registered_rx) = oneshot::channel::<()>();
            let (done_tx, done_rx) = oneshot::channel::<()>();
            let queue_for_waiter = queue.clone();
            let wait = tokio::spawn(async move {
                let mut quiesce = Box::pin(quiesce(&queue_for_waiter));
                let first_poll = {
                    let waker = futures::task::noop_waker_ref();
                    let mut cx = std::task::Context::from_waker(waker);
                    quiesce.as_mut().poll(&mut cx)
                };
                // With the lease still held, the first poll must not resolve:
                // a mutation making quiesce return while wrapped work is live
                // fails exactly here.
                assert!(
                    matches!(first_poll, Poll::Pending),
                    "quiesce must stay pending while a lease is live"
                );
                let _ = registered_tx.send(());
                quiesce.await;
                done_for_waiter.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = done_tx.send(());
            });

            // Deterministic rendezvous: the waiter has registered while the
            // lease is still held.
            registered_rx
                .await
                .expect("the waiter registered its quiescence wait");
            // No timing oracle: by construction above, the queue still holds
            // the lease and the waiter, so completion here would mean quiesce
            // resolved before the last lease drop.
            assert!(
                !done.load(std::sync::atomic::Ordering::SeqCst),
                "quiesce must not complete before the last lease drop"
            );

            // The intentionally cancelled quiescence wait stays meaningful:
            // poll it once so its registration actually happens (like the
            // spawned waiter's), assert it is pending while the lease is live,
            // then drop it — a cancelled wait leaves only a stale receipt in
            // the waiter list, and the next release drains exactly the
            // registered set.
            let queue_for_cancelled = queue.clone();
            let mut cancelled = Box::pin(async move { quiesce(&queue_for_cancelled).await });
            let cancelled_poll = {
                let waker = futures::task::noop_waker_ref();
                let mut cx = std::task::Context::from_waker(waker);
                cancelled.as_mut().poll(&mut cx)
            };
            assert!(
                matches!(cancelled_poll, Poll::Pending),
                "the cancelled wait registers and stays pending while the lease is live"
            );
            drop(cancelled);

            // Drop the last lease; the registered waiter must be woken.
            drop(lease);
            // Liveness bound only: a mutation that removes the last-lease wake
            // makes this hang and the timeout fail, while the ordering
            // assertions above remain time-free.
            tokio::time::timeout(std::time::Duration::from_secs(5), done_rx)
                .await
                .expect("the last lease drop wakes the registered waiter")
                .expect("the completion receipt arrives");
            wait.await.expect("the waiter task completes");
        }

        #[tokio::test]
        async fn quiesce_resolves_immediately_when_no_wrapped_work_is_live() {
            let queue = new_queue();
            tokio::time::timeout(std::time::Duration::from_secs(1), quiesce(&queue))
                .await
                .expect("an already-quiet queue resolves without waiting");
            // An inert lease (a context without a role queue) counts nothing;
            // dropping it must not touch this queue's own activity count.
            let inert = acquire_lease(None);
            drop(inert);
        }
    }
}

#[cfg(test)]
mod loss_tests {
    use iroh::endpoint::ApplicationClose;

    use super::*;

    #[test]
    fn an_open_connection_is_paths_gone_and_each_close_reason_has_its_own_token() {
        assert_eq!(loss_token(None), "paths-gone");
        let application = ConnectionError::ApplicationClosed(ApplicationClose {
            error_code: VarInt::from_u32(0),
            reason: "".into(),
        });
        assert_eq!(loss_token(Some(&application)), "peer-closed");
        assert_eq!(loss_token(Some(&ConnectionError::TimedOut)), "timed-out");
        assert_eq!(loss_token(Some(&ConnectionError::Reset)), "reset");
        assert_eq!(loss_token(Some(&ConnectionError::LocallyClosed)), "local");
        assert_eq!(loss_token(Some(&ConnectionError::VersionMismatch)), "other");
    }
}
