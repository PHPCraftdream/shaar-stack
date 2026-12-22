//! Where the control requests of one call go: the route a data dial of the destination
//! takes and, for a key-only one, the Yggdrasil standby beside it (PDN-6).

use std::net::SocketAddr;

use crate::network::{NativeDial, YggDial};
use crate::startup::facade::{Peer, PeerTarget, SdkError};

/// How a control request reaches a destination.
pub(super) enum Route {
    /// From a socket of its own to this address, as a Direct lane dials.
    Direct(SocketAddr),
    /// The record candidates through the live Server's native stack, as a key-only
    /// lane dials.
    Native(NativeDial, Vec<SocketAddr>),
    /// A key-only destination with a standby: the native path, its record lookup included,
    /// runs with the request, and Yggdrasil beside it.
    StandBy(NativeDial, YggDial),
}

impl Peer {
    /// The route of a control request to `target`, refusing what `connect` refuses: a
    /// stopped Peer and a key-only target of a Direct Peer. Where the Server holds a
    /// Yggdrasil payload endpoint and does not refuse the key, the standby comes with the
    /// route and the record lookup is left to the request; another key-only target costs
    /// its one lookup here. cancel-safe: NO — cancellation abandons the lookup.
    pub(super) async fn route(&self, target: PeerTarget) -> Result<Route, SdkError> {
        if self.stop_asked() {
            return Err(SdkError::Closed);
        }
        if let Some(address) = target.address() {
            return Ok(Route::Direct(address));
        }
        let key = target.key();
        if let Some(stack) = &self.stack
            && let Some(ygg) = stack.standby.as_ref().filter(|ygg| ygg.may_ask(key))
        {
            return Ok(Route::StandBy(stack.dial.clone(), ygg.clone()));
        }
        let addresses = self.resolve_addresses(key, false).await?;
        let stack = self.stack.as_ref().ok_or(SdkError::Closed)?;
        Ok(Route::Native(stack.dial.clone(), addresses))
    }

    /// The standby of this Peer's Server (test seam only).
    #[cfg(test)]
    pub(crate) fn standby_dial(&self) -> Option<&YggDial> {
        self.stack.as_ref().and_then(|stack| stack.standby.as_ref())
    }
}
