//! Actions address an installed lane generation, never a new destination.

use super::super::attached::Action;
use super::super::lane::{Lane, LaneOpenReply, PeerError};
use super::{Peer, PeerTarget};
use crate::ConnectionActionError as Error;
use crate::identity::PeerKey;
use crate::network::KeyPause;
use crate::path::PathKind;
use crate::startup::facade::server::valid_close_reason;
use crate::startup::facade::{OpenedStream, RunningServer, SdkError, StreamPath};
use tokio::sync::{oneshot, watch};

impl Lane {
    /// The number of closes so far: an open that began under another number leaves.
    pub(super) fn closed_signal(&self) -> watch::Receiver<u64> {
        self.closes.subscribe()
    }
}

impl Peer {
    /// Clones the close notification target without holding the lane itself.
    pub(super) fn close_notification(&self, key: PeerKey) -> Option<watch::Sender<u64>> {
        self.lanes
            .lock()
            .expect("the peer lane map lock")
            .by_key
            .get(&key)
            .map(|lane| lane.closes.clone())
    }
}

/// Counts a close without telling the waiting opens. Returns whether there are any.
fn forbid_retries(closes: &watch::Sender<u64>) -> bool {
    closes.send_if_modified(|count| {
        *count += 1;
        false
    });
    closes.receiver_count() > 0
}

/// Tells the waiting opens of the last close.
fn release_opens(closes: &watch::Sender<u64>) {
    closes.send_modify(|_| {});
}

/// Resolves once the contact is paused; never without a Server.
async fn paused(pause: &mut Option<KeyPause>) {
    match pause {
        Some(pause) => pause.turns(true).await,
        None => std::future::pending().await,
    }
}

impl Peer {
    /// Opens one stream to `target` and proves its admission.
    ///
    /// The first call for a distinct key builds and starts one destination
    /// lane; later calls reuse it, and a later target with the same key keeps
    /// the first registered lane. Concurrent calls for the same destination
    /// share that one lane. A Direct target builds one Direct Client with a
    /// clone of this Peer's identity and is accepted by both Direct and
    /// composed Peers. A key-only target is accepted only by a composed Peer
    /// ([`PeerError::NotComposed`] for a Direct Peer, before any destination is
    /// registered), requires the live attach stack ([`SdkError::Closed`] when
    /// the Server has ended), and dials the key's record candidates natively
    /// through the live Server's native stack, with the Server's Yggdrasil
    /// standby while the native path is missing, where it has one; its record lookup
    /// is a network one, never served from the lookup cache. A Direct
    /// destination that went away answers [`PeerError::PeerDown`], and the
    /// next open rebuilds its lane (the peer may have come back); a key-only
    /// destination's errors stay `SdkError::Forward(..)`, a denial `SdkError::AccessDenied`. A lane that can stand by
    /// is built at once, its lookup beside it; one whose lookup finds nothing and whose
    /// first open finds no route goes, and that open answers as the lookup did. A first build that
    /// fails (a lookup without a record, a failed lookup, a failed start) frees
    /// the destination slot again before the error returns, so failed dials
    /// never exhaust the destination limit; so does a dropped first build, unless
    /// another call holds the same destination. A new destination
    /// beyond that limit is refused with [`PeerError::LimitReached`] before
    /// its lane starts. A paused contact ([`Peer::pause_contact`]) is refused with
    /// [`PeerError::ContactPaused`] and gets no lane; an open that still waits
    /// when the pause comes ends the same way.
    /// A stop request, through this Peer or its
    /// [`ServerControl`](crate::ServerControl), refuses new
    /// opens with [`SdkError::Closed`], and an open waiting for room in a lane's
    /// bounded queue ends with [`SdkError::Closed`] when the stop arrives, as does
    /// an open cut by [`Peer::forget`].
    /// cancel-safe: NO — cancellation abandons the caller's result; the
    /// destination may still observe the open.
    pub async fn connect(&self, target: PeerTarget) -> Result<OpenedStream, SdkError> {
        if self.stop_asked() {
            return Err(SdkError::Closed);
        }
        let mut pause = self.server.as_ref().map(|server| {
            let control = server.control();
            control.pause_of(target.key())
        });
        if pause.as_ref().is_some_and(KeyPause::is_on) {
            return Err(SdkError::Peer(PeerError::ContactPaused));
        }
        if target.address().is_none() {
            if self.direct {
                return Err(SdkError::Peer(PeerError::NotComposed));
            }
            if self.stack.is_none() || self.server.as_ref().is_some_and(RunningServer::ended) {
                return Err(SdkError::Closed);
            }
        }
        loop {
            let claim = self.claim(target.key())?;
            let mut closes = claim.lane().closed_signal();
            let born = *closes.borrow();
            let served = async {
                let Some(handle) = self.lane_handle(&claim, target).await? else {
                    return Ok(None);
                };
                let (reply, answer) = oneshot::channel();
                let open = LaneOpenReply {
                    closes: born,
                    reply,
                };
                let answered = match handle.opens.send(open).await {
                    Ok(()) => answer.await.ok(),
                    Err(_) => None,
                };
                if answered.is_none() {
                    // Its task is ending on another thread: the next open must not queue there.
                    handle.opens.closed().await;
                }
                Ok::<_, SdkError>(Some((handle, answered)))
            };
            let served = tokio::select! {
                biased;
                // [`Peer::close`]: the lane drops what its caller no longer waits for.
                Ok(_) = closes.wait_for(|closes| *closes != born) => return Err(SdkError::Closed),
                () = paused(&mut pause) => return Err(SdkError::Peer(PeerError::ContactPaused)),
                served = served => served?,
            };
            let Some((handle, answered)) = served else {
                continue;
            };
            // The lane ended for want of a record and a route: its place is freed here.
            let unfound = claim.lane().is_unfound();
            let Some(outcome) = answered else {
                // It ended under this open, which asks a new one.
                if unfound && !self.stop_asked() {
                    continue;
                }
                let cut = self.stop_asked() || claim.lane().is_retired();
                let error = handle.unanswered(cut, target.address().is_some());
                #[cfg(feature = "peer-probe")]
                handle.record_unanswered(self.key(), target.key(), &error);
                return Err(error);
            };
            if unfound {
                let _starting = claim.lane().starting.lock().await;
                // A panicked lane task has no caller of its own to be reported to here.
                let _ = self.discard(&claim).await;
            }
            return handle.recheck_direct_denial(outcome);
        }
    }

    /// Pauses one contact: the Server refuses its new connections, as
    /// [`ServerControl::pause_contact`](crate::ServerControl::pause_contact) says, and this Peer
    /// does not dial it: an open answers [`PeerError::ContactPaused`], and a lane whose link
    /// ends dials again only after the resume. Streams that are open go on.
    pub fn pause_contact(&self, key: PeerKey) -> Result<(), crate::AccessError> {
        let server = self.server.as_ref().ok_or(crate::AccessError::Closed)?;
        server.pause_contact(key)
    }

    /// Ends the pause of one contact; a lane that lost its link in the pause dials at once.
    pub fn resume_contact(&self, key: PeerKey) -> Result<(), crate::AccessError> {
        let server = self.server.as_ref().ok_or(crate::AccessError::Closed)?;
        server.resume_contact(key)
    }

    /// Whether the contact is paused; `false` for a key that is not in the allowlist.
    pub fn is_contact_paused(&self, key: PeerKey) -> bool {
        self.server
            .as_ref()
            .is_some_and(|server| server.is_contact_paused(key))
    }

    /// Request a direct attempt on an existing destination lane, Direct or key-only.
    pub async fn try_direct(&self, key: PeerKey) -> Result<(), crate::ConnectionActionError> {
        self.action(key, Action::TryDirect).await
    }

    /// Prefer a path for future streams without moving existing streams; the
    /// destination lane must already exist.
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

    /// Disconnects the destination lane and any inbound sessions for this key.
    /// The reason may contain up to 64 printable ASCII bytes, including spaces.
    /// With no pending open, a missing lane and no inbound session answers `NotConnected`.
    /// A live Direct lane closes its Direct connection; a key-only lane closes its attached route owner.
    ///
    /// An open of this key that still waits, for its lane, its route or its record, ends with
    /// [`SdkError::Closed`](crate::SdkError::Closed) and is not tried again; a later open is
    /// served as usual.
    pub async fn close(
        &self,
        key: PeerKey,
        reason: &str,
    ) -> Result<(), crate::ConnectionActionError> {
        if !valid_close_reason(reason) {
            return Err(Error::InvalidReason);
        }
        let server = self.server.as_ref().ok_or(Error::Ended)?;
        if self.stop_asked() || server.ended() {
            return Err(Error::Ended);
        }
        // Clone the notification target while the map still owns the lane. Keeping the
        // lane itself here would keep its destination slot occupied after a cancelled build.
        let closes = self.close_notification(key);
        let waiting = closes.as_ref().is_some_and(forbid_retries);
        let inbound = server.close(key, reason).await;
        // The opens leave after the action is queued, so that a route which only one of them
        // holds is still there to take the reason.
        let release = || {
            if let Some(closes) = &closes {
                release_opens(closes);
            }
        };
        let action = Action::Disconnect(reason.to_owned());
        let outbound = self.queue_action(key, action, release).await;
        release();
        match (outbound, inbound) {
            (Err(Error::NotConnected), Err(Error::NotConnected)) if waiting => Ok(()),
            (Err(Error::NotConnected), other) | (other, Err(Error::NotConnected)) => other,
            (outbound, inbound) => outbound.and(inbound),
        }
    }

    async fn action(&self, key: PeerKey, action: Action) -> Result<(), Error> {
        self.queue_action(key, action, || {}).await
    }

    /// The request travels through the lane's bounded action queue and never creates a lane.
    /// `Ended` is this Peer: a lane that is gone, or goes meanwhile, is no connection.
    async fn queue_action(
        &self,
        key: PeerKey,
        action: Action,
        queued: impl FnOnce(),
    ) -> Result<(), Error> {
        let result = self.lane_action(key, action, queued).await;
        let over = self.stop_asked() || self.server.as_ref().is_none_or(RunningServer::ended);
        match result {
            _ if over => Err(Error::Ended),
            Err(Error::Ended) => Err(Error::NotConnected),
            result => result,
        }
    }

    async fn lane_action(
        &self,
        key: PeerKey,
        action: Action,
        queued: impl FnOnce(),
    ) -> Result<(), Error> {
        if self.stop_asked() {
            return Err(Error::Ended);
        }
        let handle = {
            let lanes = self.lanes.lock().expect("the peer lane map lock");
            let lane = lanes.by_key.get(&key).filter(|lane| !lane.is_retired());
            lane.and_then(|lane| lane.current())
                .ok_or(Error::NotConnected)?
        };
        let mut retired = handle.stop.subscribe();
        if *retired.borrow() || handle.opens.is_closed() {
            return Err(Error::NotConnected);
        }
        let (reply, answer) = oneshot::channel();
        handle
            .actions
            .as_ref()
            .ok_or(Error::NotConnected)?
            .send(action, reply)?;
        queued();
        let mut stopped = self.server_stop.clone();
        tokio::select! {
            result = answer => result.unwrap_or(Err(Error::NotConnected)),
            _ = stopped.wait_for(|stop| *stop) => Err(Error::Ended),
            _ = retired.changed() => Err(Error::NotConnected),
            () = handle.opens.closed() => Err(Error::NotConnected),
        }
    }
}
