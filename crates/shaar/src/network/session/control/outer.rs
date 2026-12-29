//! The question which address of our socket the peer of a direct link sees.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;

use iroh::TransportAddr;
use iroh::endpoint::Connection;

use super::{Answer, Request};
use crate::config::address_scope::is_public_ip;
use crate::network::{NativeDial, NetworkError, Session};

/// The answer of the peer, bounded by the control exchange.
pub(crate) type OuterAnswer =
    Pin<Box<dyn Future<Output = Result<SocketAddr, NetworkError>> + Send>>;

/// The remote address of the selected path, when it is an IP path.
pub(super) fn selected_ip(connection: &Connection) -> Option<SocketAddr> {
    let paths = connection.paths();
    let selected = paths.iter().find(|path| path.is_selected())?;
    match selected.remote_addr() {
        TransportAddr::Ip(address) => Some(*address),
        _ => None,
    }
}

impl NativeDial {
    /// Asks the peer of `link` over this socket. A peer at a local address sees a local one of
    /// ours, so only one at a public address is asked.
    pub(crate) fn ask_outer(&self, link: &Session) -> Option<OuterAnswer> {
        let address = selected_ip(&link.connection)?;
        if !is_public_ip(address.ip().to_canonical()) {
            return None;
        }
        let (dial, peer) = (self.clone(), link.peer_id());
        Some(Box::pin(async move {
            let asked = dial.control_exchange(peer, address, &Request::AskAddress);
            match asked.await? {
                Answer::Address(seen) => Ok(seen),
                _ => Err(NetworkError::Protocol),
            }
        }))
    }
}
