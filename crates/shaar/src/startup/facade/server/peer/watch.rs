//! The view of one contact over both directions of a Peer.

use std::sync::Arc;

use tokio::sync::watch;

use super::Peer;
use crate::identity::PeerKey;
use crate::network::{ConnectionObserver, ConnectionSnapshot, History};
use crate::startup::facade::{RunningServer, StreamPath};

impl Peer {
    /// Watches which path a new stream to `key` would take now: none while the lane holds
    /// no route, which an open may still dial. `None` without a key-only lane for `key`, and
    /// once this Peer or its Server was asked to stop or the Server ended. The value present
    /// at the call counts as seen. The watch closes when the lane goes; streams already open
    /// never move. Do not hold a borrow of it across an await: the lane writes it as it runs.
    pub fn watch_path(&self, key: PeerKey) -> Option<watch::Receiver<Option<StreamPath>>> {
        if self.stop_asked() || self.server.as_ref().is_some_and(RunningServer::ended) {
            return None;
        }
        // Read under the map lock: a clone of the lane would count as its holder.
        let lanes = self.lanes.lock().expect("the peer lane map lock");
        let lane = lanes.by_key.get(&key).filter(|lane| !lane.is_retired())?;
        let mut paths = lane.current()?.paths?;
        paths.mark_unchanged();
        Some(paths)
    }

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
        let read = move || {
            let lanes = lanes.upgrade().filter(|_| !*stopped.borrow())?;
            let outbound = {
                let lanes = lanes.lock().expect("the peer lane map lock");
                let lane = lanes.by_key.get(&key).filter(|lane| !lane.is_retired());
                lane.and_then(|lane| lane.current())
                    .map(|handle| handle.observer)
            };
            Some(outbound.into_iter().chain(inbound.clone()).collect())
        };
        ConnectionObserver::contact_with_history(read, self.close_history(key))
    }

    /// Where every link of `key` leaves its last close reason, in either direction.
    pub(super) fn close_history(&self, key: PeerKey) -> History {
        let server = self.server.as_ref();
        server.map_or_else(History::default, |server| {
            server.observer.close_history(key)
        })
    }

    /// One sample of the connection to `key`.
    pub fn connection_snapshot(&self, key: PeerKey) -> ConnectionSnapshot {
        self.watch_connection(key).snapshot()
    }
}
