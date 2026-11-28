//! The handover step (leaf BDAY-2c-1): a birthday-trial hit becomes a QUIC session. It takes the
//! socket that a hit gave a NAT mapping and the endpoint of the hit peer, binds a hit endpoint,
//! attaches the socket to it (the trial's own datagrams are kept out of QUIC) and either dials the
//! peer's key (the hard side) or waits for the peer's handshake (the easy side). The session that
//! comes out owns its endpoint, so the endpoint and the socket live exactly as long as the session.

use std::{net::SocketAddrV4, sync::Arc, time::Duration};

use iroh_base::PublicKey;
use tokio::{net::UdpSocket, sync::Semaphore};

use super::HitEndpoint;
use crate::identity::Identity;
use crate::network::signaling::spray;
use crate::network::{Allowlist, Limits, NetworkError, Session};

/// Which end of the handshake this device is after a hit.
pub(crate) enum Direction {
    /// The hard side dials the key of the peer over the hit socket.
    Dial(PublicKey),
    /// The easy side waits for the handshake of an allowed peer on its spray socket.
    Accept,
}

/// What a role gives the handover once: its identity, whom it lets in, its limits and the
/// admission pool it shares with its main endpoints.
pub(crate) struct Handover {
    identity: Identity,
    allowed: Box<[PublicKey]>,
    limits: Limits,
    slots: Arc<Semaphore>,
}

impl Handover {
    pub(crate) fn new(
        identity: &Identity,
        allowed: &[PublicKey],
        limits: Limits,
        slots: Arc<Semaphore>,
    ) -> Self {
        Self {
            identity: identity.clone(),
            allowed: allowed.into(),
            limits,
            slots,
        }
    }

    /// Turns a hit into a session within `window`: the endpoint is closed and the socket released
    /// when the handshake does not complete in time or fails. One attempt, no retry: the hit peer
    /// is the only source the endpoint hears.
    /// cancel-safe: NO — cancellation drops a bound endpoint without a drain.
    pub(crate) async fn open(
        &self,
        socket: UdpSocket,
        peer: SocketAddrV4,
        direction: Direction,
        window: Duration,
    ) -> Result<Session, NetworkError> {
        let mut endpoint = HitEndpoint::bind(
            &self.identity,
            Allowlist::new(&self.allowed)?,
            self.limits,
            Arc::clone(&self.slots),
        )
        .await?;
        if let Err(error) = endpoint.attach(socket, peer, spray::is_datagram) {
            endpoint.close().await;
            return Err(error);
        }
        let opened = match direction {
            Direction::Dial(key) => tokio::time::timeout(window, endpoint.connect(key)).await,
            Direction::Accept => tokio::time::timeout(window, endpoint.accept()).await,
        }
        .unwrap_or(Err(NetworkError::Deadline));
        match opened {
            Ok(mut session) => {
                session.owner = Some(endpoint);
                Ok(session)
            }
            Err(error) => {
                endpoint.close().await;
                Err(error)
            }
        }
    }
}

/// Longest wait for the handshake of a handover, on either side, counted from the hit.
pub(crate) const HANDOVER_WINDOW: Duration = Duration::from_secs(15);
/// Longest wait to give a finished session to whoever collects it (the role loop or the dial); a
/// session that nobody collects in time is closed, not kept.
const DELIVERY_WINDOW: Duration = Duration::from_secs(5);

/// The handover of a role together with the one-slot channel on which the sessions of its hits
/// reach the role (the accept loop of the Server, the next dial of the Client).
#[derive(Clone)]
pub(crate) struct HitSink {
    handover: Arc<Handover>,
    sessions: tokio::sync::mpsc::Sender<Session>,
}

impl HitSink {
    /// The sink and the receiver that the role reads the sessions of its hits from.
    pub(crate) fn channel(handover: Handover) -> (Self, tokio::sync::mpsc::Receiver<Session>) {
        let (sessions, receiver) = tokio::sync::mpsc::channel(1);
        (
            Self {
                handover: Arc::new(handover),
                sessions,
            },
            receiver,
        )
    }

    /// Turns one hit into a session, gives it to the receiver and prints one operator line.
    /// `true` when the session was delivered.
    /// cancel-safe: NO — cancellation drops a bound endpoint without a drain.
    pub(crate) async fn deliver(
        &self,
        socket: UdpSocket,
        peer: SocketAddrV4,
        direction: Direction,
    ) -> bool {
        let started = tokio::time::Instant::now();
        let outcome = match self
            .handover
            .open(socket, peer, direction, HANDOVER_WINDOW)
            .await
        {
            Ok(session) => match self.sessions.send_timeout(session, DELIVERY_WINDOW).await {
                Ok(()) => Ok(()),
                Err(_) => Err("undelivered"),
            },
            Err(error) => Err(failure_token(&error)),
        };
        eprintln!("{}", outcome_line(outcome, started.elapsed()));
        outcome.is_ok()
    }
}

/// The word that names why a handover failed: a fixed token, never an address or a key.
pub(super) fn failure_token(error: &NetworkError) -> &'static str {
    match error {
        NetworkError::Deadline => "deadline",
        NetworkError::AccessDenied => "access-denied",
        NetworkError::PeerMismatch => "peer-mismatch",
        NetworkError::Capacity => "capacity",
        NetworkError::Closed => "closed",
        NetworkError::Connect(_) | NetworkError::Handshake(_) | NetworkError::Protocol => {
            "handshake"
        }
        _ => "other",
    }
}

/// The operator line of one handover: the outcome and the time, nothing else.
pub(super) fn outcome_line(outcome: Result<(), &'static str>, elapsed: Duration) -> String {
    match outcome {
        Ok(()) => format!(
            "shaar: spray handover outcome=ok elapsed_ms={}",
            elapsed.as_millis()
        ),
        Err(token) => format!(
            "shaar: spray handover outcome=failed:{token} elapsed_ms={}",
            elapsed.as_millis()
        ),
    }
}
