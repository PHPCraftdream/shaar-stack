//! The relay phase of a native dial: the reservation and the end of the negotiation.

#![forbid(unsafe_code)]

use std::future::Future;

use shaar_p2p::{RelayAddr, RelayLease};
use tokio::time::{Instant, timeout_at};

use super::Denial;
use crate::network::signaling::RelayOperations;
use crate::network::{NetworkError, Session};
use crate::path::DialError;

/// Reserves the configured relay exactly once per dialer lifetime over the retained ops
/// handle. With no configured relay there is no negotiation target (L0). The caller owns the
/// lease; the address itself comes from the validated signaling settings, never from the
/// lease (`RelayLease::relay` consumes the lease).
/// cancel-safe: NO — an admitted reservation is reconciled by the carrier.
pub(in crate::startup::role) async fn reserve_once(
    relay: &Option<(RelayAddr, RelayOperations)>,
    lease: &mut Option<RelayLease>,
    address: RelayAddr,
) -> Result<(), DialError> {
    if lease.is_some() {
        return Ok(());
    }
    let Some((_, ops)) = relay.as_ref() else {
        return Err(DialError);
    };
    let ops = ops.clone();
    *lease = Some(ops.reserve(address).await.map_err(|_| DialError)?);
    Ok(())
}

/// The session that `dial` negotiates, once it carries a Native path: a Custom negotiation
/// connection is not yet a Native payload route. A denial in either step is noted.
/// cancel-safe: NO — handshakes may complete after cancellation.
pub(in crate::startup::role) async fn negotiated(
    dial: impl Future<Output = Result<Session, NetworkError>>,
    deadline: Instant,
    denial: &Denial,
) -> Result<Session, DialError> {
    let session = match timeout_at(deadline, dial).await {
        Ok(Ok(session)) => session,
        Ok(Err(error)) => {
            denial.note(error);
            return Err(DialError);
        }
        Err(_) => return Err(DialError),
    };
    match timeout_at(deadline, session.native_ready()).await {
        Ok(Ok(())) => Ok(session),
        Ok(Err(error)) => {
            denial.note(error);
            Err(DialError)
        }
        Err(_) => Err(DialError),
    }
}
