use std::fmt;

use futures::Stream;
use iroh::endpoint::{Connection, ConnectionError, VarInt};

use super::{AdmissionPermit, AdmissionSlots, NetworkError};
use crate::identity::PeerKey;

#[cfg(any(feature = "peer-probe", test))]
pub mod refusal_probe;

pub(crate) const ACCESS_DENIED: u32 = 1;

/// Silent peer-probe diagnostic: records the close code of `ApplicationClosed`
/// and `ConnectionClosed`, and the redacted `observe::close_cause` token for
/// every remaining category. No output is ever printed.
#[cfg(any(feature = "peer-probe", test))]
pub(in crate::network) fn record_close(
    caller: PeerKey,
    target: PeerKey,
    stage: &str,
    reason: &ConnectionError,
) {
    match reason {
        ConnectionError::ApplicationClosed(closed) => crate::network::refusal_probe::record(
            caller,
            target,
            format_args!("{stage} application {:?}", closed.error_code),
        ),
        ConnectionError::ConnectionClosed(closed) => crate::network::refusal_probe::record(
            caller,
            target,
            format_args!("{stage} transport {:?}", closed.error_code),
        ),
        other => crate::network::refusal_probe::record(
            caller,
            target,
            format_args!("{stage} {}", super::observe::close_cause(other)),
        ),
    }
}

mod lease;
pub(super) mod observe;

// The FLEX-L4a control channel: most items are now live; the remaining
// client-only items carry their own per-item expects.
pub(crate) mod control;

pub(crate) use lease::ControlLease;
pub use lease::MAX_SESSIONS_PER_KEY;
pub(in crate::network) use lease::Registry;
pub(crate) use lease::SessionLease;

/// Where a Session came from: the local endpoint key and the exact admission
/// pool (Arc allocation identity) that accepted it. Built only by the network
/// constructors at the real accept/connect sites; no public constructor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Origin {
    pub(crate) local: PeerKey,
    pub(crate) pool: usize,
    pub(crate) path: crate::path::PathKind,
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
            path: crate::path::PathKind::Native,
        }
    }

    pub(crate) fn for_path(mut self, path: crate::path::PathKind) -> Self {
        self.path = path;
        self
    }
}

/// Fully handshaken peer. Not Clone; drop requests immediate close, not async drain.
/// The endpoint owns the separate drain/UDP shutdown boundary.
pub struct Session {
    /// The live-table registration of this session, attached by the Server
    /// ingress. It drops BEFORE the admission permit below it, so the
    /// registry never holds an entry whose permit was already released.
    pub(super) lease: Option<SessionLease>,
    pub(super) connection: Connection,
    pub(crate) observer: observe::ConnectionObserver,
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
    /// A resume uses the socket of this hit session from now on: its end lets go at once.
    pub(super) socket_kept: std::sync::atomic::AtomicBool,
    /// Which local endpoint key and exact admission pool accepted this session;
    /// set only by the network constructors, read by the Server ingress.
    pub(super) origin: Option<Origin>,
}

/// Whether the peer closed `connection` with the access-denied code.
pub(in crate::network) fn denied(connection: &Connection) -> bool {
    matches!(
        connection.close_reason(),
        Some(ConnectionError::ApplicationClosed(reason))
            if reason.error_code == VarInt::from_u32(ACCESS_DENIED)
    )
}

/// Whether this side closed `connection`.
pub(in crate::network) fn closed_here(connection: &Connection) -> bool {
    matches!(
        connection.close_reason(),
        Some(ConnectionError::LocallyClosed)
    )
}

impl Session {
    /// The redacted close category sampled at Direct teardown, even when
    /// shutdown wins the closure-observer select.
    pub(crate) fn sample_denial(&self) -> bool {
        let reason = self.connection.close_reason();
        #[cfg(any(feature = "peer-probe", test))]
        if let Some(origin) = self.origin {
            match reason.as_ref() {
                Some(reason) => {
                    record_close(origin.local, self.peer_id(), "session teardown", reason)
                }
                None => crate::network::refusal_probe::record(
                    origin.local,
                    self.peer_id(),
                    format_args!("session teardown no-close-reason"),
                ),
            }
        }
        matches!(
            reason,
            Some(ConnectionError::ApplicationClosed(reason))
                if reason.error_code == VarInt::from_u32(ACCESS_DENIED)
        )
    }

    /// Whether the peer ended this session with its access denial.
    pub(crate) fn is_denied(&self) -> bool {
        denied(&self.connection)
    }

    pub fn peer_id(&self) -> PeerKey {
        PeerKey::from_iroh(self.connection.remote_id())
    }

    /// The local Server provenance of this session: `None` only for a session
    /// whose constructor did not record it.
    pub(crate) fn accepted_by(&self) -> Option<Origin> {
        self.origin
    }

    pub(crate) fn connection_observer(&self) -> observe::ConnectionObserver {
        self.observer
            .bind(&self._admission.histories, self.peer_id());
        self.observer.clone()
    }

    /// A clone of the connection handle the live-session registry holds to
    /// close this session on a `CloseLive` removal.
    pub(crate) fn close_handle(&self) -> Connection {
        self.connection.clone()
    }

    /// Whether a removal of the peer's key closed this session. The local close
    /// looks like a lost path to the serve loop; this tells them apart.
    pub(crate) fn is_revoked(&self) -> bool {
        self.lease.as_ref().is_some_and(SessionLease::is_revoked)
    }

    /// Attaches the live-table registration when the ingress admits this
    /// session; dropping the session unregisters it.
    pub(crate) fn attach_lease(&mut self, lease: SessionLease) {
        self.lease = Some(lease);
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

    /// Notes that a resume takes the socket over, while something may still hold this session: a
    /// later close must not keep a second endpoint on it.
    pub(crate) fn leave_socket(&self) {
        self.socket_kept
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Whether this side closed the connection, by an action of the program or at its stop.
    pub(crate) fn closed_here(&self) -> bool {
        closed_here(&self.connection)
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

    /// Whether the connection ended with neither side saying so: the link fell silent.
    pub(crate) fn fell_silent(&self) -> bool {
        self.connection.close_reason().is_some_and(|reason| {
            !matches!(
                reason,
                ConnectionError::ApplicationClosed(_)
                    | ConnectionError::ConnectionClosed(_)
                    | ConnectionError::LocallyClosed
            )
        })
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
        self.turn_away(ACCESS_DENIED);
    }

    /// Refuses this session without a denial: the peer may come again.
    pub(crate) fn refuse(self) {
        self.turn_away(0);
    }

    /// Closes with `code` and releases the lease and the permit at once; a hit endpoint
    /// stays attached until the close frame has left.
    fn turn_away(mut self, code: u32) {
        self.connection.close(VarInt::from_u32(code), b"");
        let owner = self.owner.take();
        drop(self);
        if let Some(owner) = owner {
            owner.close_after_flush();
        }
    }

    /// Waits for an eligible Native path before a negotiated session is published as Native.
    /// cancel-safe: YES — the subscription borrows the Session and replays current state.
    pub(crate) async fn native_ready(&self) -> Result<(), NetworkError> {
        let ended = || {
            if self.is_denied() {
                NetworkError::AccessDenied
            } else {
                NetworkError::Closed
            }
        };
        let mut paths = self.connection.paths_stream();
        while let Some(snapshot) =
            std::future::poll_fn(|cx| std::pin::Pin::new(&mut paths).poll_next(cx)).await
        {
            if self.connection.close_reason().is_some() {
                return Err(ended());
            }
            if snapshot
                .iter()
                .any(|path| self.eligible(path.remote_addr()))
            {
                return Ok(());
            }
        }
        Err(ended())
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
        let reason = self.connection.closed().await;
        self.observer.remember_close(&reason);
        #[cfg(feature = "peer-probe")]
        if let Some(origin) = self.origin {
            record_close(origin.local, self.peer_id(), "session", &reason);
        }
        match reason {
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
        if let Some(error) = self.connection.close_reason() {
            self.observer.remember_close(&error);
        }
        let asked =
            self.closed_here() && !self.socket_kept.load(std::sync::atomic::Ordering::Acquire);
        self.connection.close(VarInt::from_u32(0), b"");
        // After the close; with no runtime left the endpoint is simply dropped. A session that
        // the program closed first sends its reason and lets go of the hit socket after that.
        // Any other lets go at once: a resume may use the socket.
        if let Some(owner) = self.owner.take() {
            if asked {
                owner.close_after_own_close();
            } else {
                owner.close_in_background();
            }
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
/// role task drains the queue while the role lives and to completion at its
/// end, so the joined teardown acknowledgement always follows the drained closes.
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
pub(crate) mod cleanup;

#[cfg(test)]
mod tests;
