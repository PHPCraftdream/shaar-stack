//! The view of one contact over both directions of a Peer.

use std::sync::Arc;

use super::Peer;
use crate::identity::PeerKey;
use crate::network::{ConnectionObserver, ConnectionSnapshot};

impl Peer {
    /// The view of the connection to `key`: the lane that this Peer opened, and while that has no
    /// open link the session that the other side opened. Both are asked anew at every snapshot,
    /// so one view lives through a reconnect, a new lane or a change of the direction. It waits
    /// while there is no link, keeps nothing alive and ends with this Peer.
    pub fn watch_connection(&self, key: PeerKey) -> ConnectionObserver {
        let lanes = Arc::downgrade(&self.lanes);
        let stopped = self.server_stop.clone();
        let inbound = self
            .server
            .as_ref()
            .map(|server| server.watch_connection(key));
        ConnectionObserver::contact(move || {
            let lanes = lanes.upgrade().filter(|_| !*stopped.borrow())?;
            let outbound = {
                let lanes = lanes.lock().expect("the peer lane map lock");
                let lane = lanes.by_key.get(&key).filter(|lane| !lane.is_retired());
                lane.and_then(|lane| lane.current())
                    .map(|handle| handle.observer)
            };
            Some(outbound.into_iter().chain(inbound.clone()).collect())
        })
    }

    /// One sample of the connection to `key`.
    pub fn connection_snapshot(&self, key: PeerKey) -> ConnectionSnapshot {
        self.watch_connection(key).snapshot()
    }
}
