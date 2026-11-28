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
