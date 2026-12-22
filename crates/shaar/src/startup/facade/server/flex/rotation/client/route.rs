//! Where the control requests of one call go: the route a data dial of the destination
//! takes and, for a key-only one, the Yggdrasil standby beside it (PDN-6).

use std::future::Future;
use std::net::SocketAddr;

use tokio::time::timeout;

use super::NATIVE_SHARE;
use crate::network::{NativeDial, YggDial};
use crate::startup::facade::{Peer, PeerError, PeerTarget, SdkError};

/// How a control request reaches a destination.
pub(super) enum Route {
    /// From a socket of its own to this address, as a Direct lane dials.
    Direct(SocketAddr),
    /// The record candidates through the live Server's native stack, as a key-only
    /// lane dials, then the standby where there is one.
    Native(NativeDial, Vec<SocketAddr>, Option<Standby>),
}

/// The Yggdrasil standby of a key-only route.
pub(super) struct Standby {
    pub(super) dial: YggDial,
    /// Why the lookup gave no candidate; the outcome when the standby fails too.
    pub(super) missed: Option<PeerError>,
}

impl Peer {
    /// The route of a control request to `target`, refusing what `connect` refuses: a
    /// stopped Peer and a key-only target of a Direct Peer. A key-only target costs one
    /// record lookup. Where the Server holds a Yggdrasil payload endpoint and does not
    /// refuse the key, the standby comes with the route: the lookup then has
    /// [`NATIVE_SHARE`] and its miss is no error yet.
    /// cancel-safe: NO — cancellation abandons the lookup.
    pub(super) async fn route(&self, target: PeerTarget) -> Result<Route, SdkError> {
        if self.stop_asked() {
            return Err(SdkError::Closed);
        }
        if let Some(address) = target.address() {
            return Ok(Route::Direct(address));
        }
        let key = target.key();
        let standby = self.stack.as_ref().and_then(|s| s.standby.as_ref());
        let lookup = self.resolve_addresses(key, false);
        let (addresses, standby) = match standby.filter(|dial| dial.may_ask(key)) {
            Some(dial) => {
                let (addresses, missed) = within_share(lookup).await?;
                let dial = dial.clone();
                (addresses, Some(Standby { dial, missed }))
            }
            None => (lookup.await?, None),
        };
        let stack = self.stack.as_ref().ok_or(SdkError::Closed)?;
        Ok(Route::Native(stack.dial.clone(), addresses, standby))
    }

    /// The standby of this Peer's Server (test seam only).
    #[cfg(test)]
    pub(crate) fn standby_dial(&self) -> Option<&YggDial> {
        self.stack.as_ref().and_then(|stack| stack.standby.as_ref())
    }
}

/// The candidates of `lookup` within [`NATIVE_SHARE`], or none and why: a lookup that finds
/// no record, fails or takes longer leaves the request to the standby.
pub(super) async fn within_share(
    lookup: impl Future<Output = Result<Vec<SocketAddr>, SdkError>>,
) -> Result<(Vec<SocketAddr>, Option<PeerError>), SdkError> {
    let miss = match timeout(NATIVE_SHARE, lookup).await {
        Ok(Ok(addresses)) => return Ok((addresses, None)),
        Ok(Err(SdkError::Peer(miss @ (PeerError::NotFound | PeerError::LookupFailed)))) => miss,
        Ok(Err(error)) => return Err(error),
        Err(_) => PeerError::LookupFailed,
    };
    Ok((Vec::new(), Some(miss)))
}
