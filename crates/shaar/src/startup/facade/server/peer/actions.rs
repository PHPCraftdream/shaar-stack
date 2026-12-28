//! Actions address an installed lane generation, never a new destination.

use std::sync::Arc;

use super::super::attached::Action;
use super::super::lane::Lane;
use super::Peer;
use crate::ConnectionActionError as Error;
use crate::identity::PeerKey;
use crate::path::PathKind;
use crate::startup::facade::StreamPath;
use tokio::sync::{mpsc::error::TrySendError, oneshot, watch};

impl Lane {
    /// The number of closes so far: an open that began under another number leaves.
    pub(super) fn closed_signal(&self) -> watch::Receiver<u64> {
        self.closes.subscribe()
    }

    /// Counts a close without telling the waiting opens. Returns whether there are any.
    fn forbid_retries(&self) -> bool {
        self.closes.send_if_modified(|closes| {
            *closes += 1;
            false
        });
        self.closes.receiver_count() > 0
    }

    /// Tells the waiting opens of the last close.
    fn release_opens(&self) {
        self.closes.send_modify(|_| {});
    }
}

impl Peer {
    /// Request a direct attempt on an existing key-only lane.
    pub async fn try_direct(&self, key: PeerKey) -> Result<(), crate::ConnectionActionError> {
        self.action(key, Action::TryDirect).await
    }

    /// Prefer a path for future streams without moving existing streams.
    pub async fn prefer(
        &self,
        key: PeerKey,
        path: StreamPath,
    ) -> Result<(), crate::ConnectionActionError> {
        if self.stop_asked() || self.server.as_ref().ok_or(Error::Ended)?.ended() {
            return Err(Error::Ended);
        }
        let kind = match path {
            StreamPath::Native => PathKind::Native,
            StreamPath::YggdrasilStandby => PathKind::Yggdrasil,
            StreamPath::GenericBackup => return Err(Error::UnsupportedPath),
        };
        self.action(key, Action::Prefer(Some(kind))).await
    }

    /// Restore automatic path selection on the existing lane.
    pub async fn prefer_automatic(&self, key: PeerKey) -> Result<(), crate::ConnectionActionError> {
        self.action(key, Action::Prefer(None)).await
    }

    /// Disconnect the key-only lane and any inbound sessions for this key.
    /// The reason may contain up to 64 printable ASCII bytes, including spaces.
    ///
    /// An open of this key that still waits, for its lane, its route or its record, ends with
    /// [`SdkError::Closed`](crate::SdkError::Closed) and is not tried again; a later open is
    /// served as usual.
    pub async fn close(
        &self,
        key: PeerKey,
        reason: &str,
    ) -> Result<(), crate::ConnectionActionError> {
        if reason.len() > 64 || !reason.bytes().all(|b| (b' '..=b'~').contains(&b)) {
            return Err(Error::InvalidReason);
        }
        let server = self.server.as_ref().ok_or(Error::Ended)?;
        if self.stop_asked() || server.ended() {
            return Err(Error::Ended);
        }
        // Weak: an extra holder would keep the place of a lane that nobody else wants.
        let lane = self
            .lanes
            .lock()
            .expect("the peer lane map lock")
            .by_key
            .get(&key)
            .map(Arc::downgrade)
            .unwrap_or_default();
        let waiting = lane.upgrade().is_some_and(|lane| lane.forbid_retries());
        let inbound = server.close(key, reason).await;
        // The opens leave after the action is queued, so that a route which only one of them
        // holds is still there to take the reason.
        let release = || {
            if let Some(lane) = lane.upgrade() {
                lane.release_opens();
            }
        };
        let action = Action::Disconnect(reason.to_owned());
        let outbound = self.queue_action(key, action, release).await;
        release();
        match (outbound, inbound) {
            (Err(Error::Ended), Err(Error::Ended)) if waiting => Ok(()),
            (Err(Error::Ended), result) | (result, Err(Error::Ended)) => result,
            (outbound, inbound) => outbound.and(inbound),
        }
    }

    async fn action(&self, key: PeerKey, action: Action) -> Result<(), Error> {
        self.queue_action(key, action, || {}).await
    }

    /// `queued` runs once the lane has the action and before its answer is awaited.
    async fn queue_action(
        &self,
        key: PeerKey,
        action: Action,
        queued: impl FnOnce(),
    ) -> Result<(), Error> {
        let mut stopped = self.server_stop.clone();
        if self.stop_asked() || self.server.as_ref().ok_or(Error::Ended)?.ended() {
            return Err(Error::Ended);
        }
        let handle = {
            let lanes = self.lanes.lock().expect("the peer lane map lock");
            lanes
                .by_key
                .get(&key)
                .filter(|lane| !lane.is_retired())
                .and_then(|lane| lane.current())
                .ok_or(Error::Ended)?
        };
        let actions = handle.actions.ok_or(Error::Ended)?;
        let mut retired = handle.stop.subscribe();
        if *retired.borrow() || handle.opens.is_closed() {
            return Err(Error::Ended);
        }
        let (reply, answer) = oneshot::channel();
        actions
            .try_send((action, reply))
            .map_err(|error| match error {
                TrySendError::Full(_) => Error::Busy,
                TrySendError::Closed(_) => Error::Ended,
            })?;
        queued();
        tokio::select! {
            result = answer => result.unwrap_or(Err(Error::Ended)),
            _ = stopped.wait_for(|stop| *stop) => Err(Error::Ended),
            _ = retired.changed() => Err(Error::Ended),
            () = handle.opens.closed() => Err(Error::Ended),
        }
    }
}
