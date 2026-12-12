use std::fmt;

use futures::Stream;
use iroh::endpoint::{Connection, ConnectionError, VarInt};
use tokio::sync::OwnedSemaphorePermit;

use super::NetworkError;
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
    /// its slot semaphore Arc. Two pools of one Server share the same Arc, so
    /// they share one token; every distinct pool has a distinct token.
    pub(crate) fn pool_token(slots: &std::sync::Arc<tokio::sync::Semaphore>) -> usize {
        std::sync::Arc::as_ptr(slots) as *const u8 as usize
    }

    /// The origin of a session that `local` accepted over the pool `slots`.
    pub(crate) fn new(local: PeerKey, slots: &std::sync::Arc<tokio::sync::Semaphore>) -> Self {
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
    pub(super) _admission: OwnedSemaphorePermit,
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
/// Scope: only threads that run under a role context can register (the role
/// thread and its runtime workers install the same queue). A drop on a
/// foreign thread or on a plain blocking-pool thread still falls back to the
/// runtime-handle spawn or the plain endpoint drop, exactly as before.
pub(crate) mod cleanup {
    use std::cell::RefCell;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};

    /// Outstanding closes one role may queue for its drain.
    const MAX_QUEUED: usize = 256;

    type CloseFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
    pub(crate) type Queue = Arc<Mutex<Vec<CloseFuture>>>;

    thread_local! {
        static ROLE_CLEANUP: RefCell<Option<Queue>> = const { RefCell::new(None) };
    }

    /// Creates the queue one role thread shares with its runtime workers.
    pub(crate) fn new_queue() -> Queue {
        Arc::new(Mutex::new(Vec::new()))
    }

    /// Installs a role queue on the current thread; later registrations join it.
    pub(crate) fn install(queue: &Queue) {
        ROLE_CLEANUP.with(|slot| *slot.borrow_mut() = Some(Arc::clone(queue)));
    }

    /// Hands a close future to the role-owned facility on this thread. Returns
    /// `Ok(())` when the future was queued for the role drain, or `Err(future)`
    /// when no role context is installed, handing the future back so the caller's
    /// previous fallbacks stay in charge. Never blocks and never polls the future.
    pub(crate) fn submit(
        future: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), impl Future<Output = ()> + Send + 'static> {
        let queue = ROLE_CLEANUP.with(|slot| slot.borrow().as_ref().map(Arc::clone));
        match queue {
            Some(queue) => {
                let mut pending = queue.lock().expect("the cleanup queue is not poisoned");
                if pending.len() >= MAX_QUEUED {
                    return Err(future);
                }
                pending.push(Box::pin(future));
                Ok(())
            }
            None => Err(future),
        }
    }

    /// Drains every registered close future, including any enqueued while earlier
    /// ones were awaited. Callers must have stopped every thread that can
    /// register first (the role runtime is shut down by then), so an empty check
    /// is final and the drain cannot race a late registration.
    pub(crate) async fn drain(queue: Queue) {
        loop {
            let pending = queue
                .lock()
                .expect("the cleanup queue is not poisoned")
                .drain(..)
                .collect::<Vec<_>>();
            if pending.is_empty() {
                return;
            }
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
            install(&queue);
            for _ in 0..MAX_QUEUED {
                assert!(submit(async {}).is_ok());
            }
            assert!(submit(async {}).is_err(), "the bound hands the future back");
            assert_eq!(queue.lock().unwrap().len(), MAX_QUEUED);
            ROLE_CLEANUP.with(|slot| *slot.borrow_mut() = None);
        }

        #[test]
        fn submit_and_drain_run_every_registered_future() {
            let queue = new_queue();
            install(&queue);
            let (first_tx, mut first_rx) = tokio::sync::oneshot::channel::<&'static str>();
            let (second_tx, mut second_rx) = tokio::sync::oneshot::channel::<&'static str>();
            // Each registered future sends its own receipt once the drain runs it.
            assert!(
                submit(async move {
                    let _ = first_tx.send("first");
                })
                .is_ok()
            );
            assert!(
                submit(async move {
                    let _ = second_tx.send("second");
                })
                .is_ok()
            );
            assert!(submit(async {}).is_ok());
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(drain(Arc::clone(&queue)));
            // Nonblocking receipt checks: no sleeps, no awaiting the receivers.
            assert_eq!(first_rx.try_recv(), Ok("first"));
            assert_eq!(second_rx.try_recv(), Ok("second"));
            assert!(queue.lock().unwrap().is_empty());
            ROLE_CLEANUP.with(|slot| *slot.borrow_mut() = None);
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
