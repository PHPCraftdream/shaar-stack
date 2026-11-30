use std::fmt;

use futures::Stream;
use iroh::endpoint::{Connection, ConnectionError, VarInt};
use iroh_base::PublicKey;
use tokio::sync::OwnedSemaphorePermit;

use super::NetworkError;

pub(crate) const ACCESS_DENIED: u32 = 1;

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
}

impl Session {
    pub fn peer_id(&self) -> PublicKey {
        self.connection.remote_id()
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
