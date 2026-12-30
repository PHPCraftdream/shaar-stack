//! The handle of one started destination lane, and what an ended lane answers.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::task::Poll;

use tokio::sync::{mpsc, mpsc::error::TrySendError, oneshot, watch};

use super::super::attached::Action;
use super::{Claim, Lane, LaneOpenReply, Lanes, PeerError};
use crate::ConnectionActionError as Error;
use crate::identity::PeerKey;
use crate::network::{ForwardError, NetworkError};
use crate::startup::facade::{OpenedStream, SdkError, StreamPath};
use crate::startup::role::client::run_loop::actions::ClientAction;

/// Ends a lane that is to hold no place (`gone`) once no caller waits for it.
pub(super) fn leave(
    gone: bool,
    commands: &mpsc::Receiver<LaneOpenReply>,
    lane: &Weak<Lane>,
) -> bool {
    let leaves = gone && commands.is_empty();
    if leaves && let Some(lane) = lane.upgrade() {
        lane.unfound();
    }
    leaves
}

/// What `open` gave, or `None` once its caller has given up, which drops `open`.
pub(super) async fn wanted<T, R>(
    reply: &mut oneshot::Sender<T>,
    open: impl Future<Output = R>,
) -> Option<R> {
    tokio::select! {
        biased;
        () = reply.closed() => None,
        outcome = open => Some(outcome),
    }
}

/// The lane close watcher, kept separate from the open future so it can wake a pending open.
pub(super) async fn close_signal(close: &mut Option<watch::Receiver<u64>>, born: u64) {
    match close {
        Some(receiver) => {
            let _ = receiver.wait_for(|value| *value != born).await;
        }
        None => std::future::pending().await,
    }
}

/// Polls the reply and the open only while the generation of the open stands. The count is held
/// over each poll, so a close comes before or after the hand-over to the role, never between the
/// check and the hand-over; the poll itself never waits and takes no close.
pub(super) async fn wanted_while_open<R>(
    reply: &mut oneshot::Sender<R>,
    open: impl Future<Output = R>,
    lane: &Weak<Lane>,
    born: u64,
) -> Result<Option<R>, ()> {
    let mut wanted = std::pin::pin!(wanted(reply, open));
    std::future::poll_fn(|cx| {
        let Some(lane) = lane.upgrade() else {
            return Poll::Ready(Err(()));
        };
        let closes = lane.closes.borrow();
        if *closes != born {
            return Poll::Ready(Err(()));
        }
        wanted.as_mut().poll(cx).map(Ok)
    })
    .await
}

impl PeerError {
    /// See [`SdkError::may_pass`](crate::SdkError::may_pass).
    pub(crate) fn may_pass(&self) -> bool {
        match self {
            Self::NotComposed => false,
            Self::NotFound
            | Self::LookupFailed
            | Self::PeerDown
            | Self::ContactPaused
            | Self::LimitReached { .. } => true,
        }
    }
}

impl super::LaneClient {
    pub(in crate::startup::facade::server) fn observer(&self) -> crate::ConnectionObserver {
        match self {
            Self::Direct(client) => client.watch_connection(),
            Self::Attached(client) => client.connection_observer(),
        }
    }
}

#[derive(Clone)]
pub(in crate::startup::facade::server) enum LaneActions {
    Direct {
        sender: mpsc::Sender<ClientAction>,
        disconnected: watch::Sender<()>,
    },
    Attached(mpsc::Sender<super::super::attached::Request>),
}

impl LaneActions {
    /// Hands `action` to the role of the lane without waiting for room.
    pub(in crate::startup::facade::server) fn send(
        &self,
        action: Action,
        reply: oneshot::Sender<Result<(), Error>>,
    ) -> Result<(), Error> {
        let refused = |full| {
            if full {
                Error::Busy
            } else {
                Error::NotConnected
            }
        };
        match self {
            Self::Direct {
                sender,
                disconnected,
            } => {
                let action = match action {
                    Action::TryDirect => ClientAction::TryDirect(reply),
                    Action::Prefer(kind) => ClientAction::Prefer(kind, reply),
                    Action::Disconnect(reason) => {
                        ClientAction::Disconnect(reason, disconnected.clone(), reply)
                    }
                };
                let sent = sender.try_send(action);
                sent.map_err(|error| refused(matches!(error, TrySendError::Full(_))))
            }
            Self::Attached(sender) => {
                let sent = sender.try_send((action, reply));
                sent.map_err(|error| refused(matches!(error, TrySendError::Full(_))))
            }
        }
    }
}

/// The two per-lane signals of one started destination: the bounded open queue
/// and the stop signal that never travels through that queue.
#[derive(Clone)]
pub(in crate::startup::facade::server) struct LaneHandle {
    pub(in crate::startup::facade::server) actions: Option<LaneActions>,
    pub(in crate::startup::facade::server) opens: mpsc::Sender<super::LaneOpenReply>,
    pub(in crate::startup::facade::server) stop: watch::Sender<bool>,
    /// The path watch of a key-only lane.
    pub(in crate::startup::facade::server) paths: Option<watch::Receiver<Option<StreamPath>>>,
    /// The view of the lane's connection; it keeps nothing alive.
    pub(in crate::startup::facade::server) observer: crate::ConnectionObserver,
    /// The denial that ended the lane, set before its queue closes.
    denial: Arc<OnceLock<NetworkError>>,
    /// The authenticated denial publication of this Direct Client generation.
    direct_denial: Option<Arc<AtomicBool>>,
}

impl LaneHandle {
    /// Probe: records a startup attempt to a peer that did not answer.
    #[cfg(feature = "peer-probe")]
    pub(in crate::startup::facade::server) fn record_start(
        caller: crate::PeerKey,
        target: crate::PeerKey,
        error: &SdkError,
    ) {
        if let SdkError::Network(reason) = error {
            crate::network::refusal_probe::record(
                caller,
                target,
                format_args!("startup peer-down: {reason:?}"),
            );
        }
    }

    #[cfg(feature = "peer-probe")]
    pub(in crate::startup::facade::server) fn record_unanswered(
        &self,
        caller: crate::PeerKey,
        target: crate::PeerKey,
        error: &SdkError,
    ) {
        if matches!(error, SdkError::Peer(PeerError::PeerDown)) {
            crate::network::refusal_probe::record(
                caller,
                target,
                format_args!("unanswered open: peer-down"),
            );
        }
    }

    pub(in crate::startup::facade::server) fn new(
        opens: mpsc::Sender<super::LaneOpenReply>,
        stop: watch::Sender<bool>,
        paths: Option<watch::Receiver<Option<StreamPath>>>,
        observer: crate::ConnectionObserver,
        direct_denial: Option<Arc<AtomicBool>>,
    ) -> Self {
        Self {
            opens,
            actions: None,
            stop,
            paths,
            observer,
            denial: Arc::default(),
            direct_denial,
        }
    }

    /// Rechecks the authenticated denial evidence of this exact Direct Client generation.
    pub(in crate::startup::facade::server) fn recheck_direct_denial(
        &self,
        outcome: Result<OpenedStream, SdkError>,
    ) -> Result<OpenedStream, SdkError> {
        match outcome {
            Err(SdkError::Forward(
                ForwardError::PeerClosed
                | ForwardError::PathUnavailable
                | ForwardError::Deadline
                | ForwardError::Io(_)
                | ForwardError::StreamReset
                | ForwardError::Protocol,
            )) if self
                .direct_denial
                .as_ref()
                .is_some_and(|denied| denied.load(Ordering::SeqCst)) =>
            {
                Err(SdkError::AccessDenied)
            }
            outcome => outcome,
        }
    }

    /// Where the lane task records the denial that ends it.
    pub(in crate::startup::facade::server) fn denial(&self) -> Arc<OnceLock<NetworkError>> {
        Arc::clone(&self.denial)
    }

    /// The error of an open that the lane ended without answering: a lane `cut`
    /// by a stopping Peer or by `forget` answers [`SdkError::Closed`]; a denied
    /// destination keeps that answer; otherwise a Direct destination is reported
    /// down and a key-only destination stays [`SdkError::Closed`].
    pub(in crate::startup::facade::server) fn unanswered(
        &self,
        cut: bool,
        direct: bool,
    ) -> SdkError {
        match self.denial.get() {
            _ if cut => SdkError::Closed,
            Some(denial) => SdkError::from(*denial),
            None if direct => SdkError::Peer(PeerError::PeerDown),
            None => SdkError::Closed,
        }
    }
}

/// The answer to the opens of an ended lane, given the error of the open that found
/// it gone and the joined client outcome: a Direct lane keeps the typed denial that
/// the open or its role heard and otherwise reports the destination down; an
/// attached lane reports `Closed`.
pub(super) fn gone_error(
    direct: bool,
    found: &SdkError,
    joined: &Result<(), SdkError>,
) -> SdkError {
    // The stop of the client can win over its role's own report of the denial.
    if direct && matches!(found, SdkError::AccessDenied) {
        return SdkError::AccessDenied;
    }
    match joined {
        Err(SdkError::AccessDenied) if direct => SdkError::AccessDenied,
        Err(SdkError::Network(NetworkError::PeerMismatch)) if direct => {
            SdkError::Network(NetworkError::PeerMismatch)
        }
        _ if direct => SdkError::Peer(PeerError::PeerDown),
        _ => SdkError::Closed,
    }
}

impl<'a> Claim<'a> {
    /// Takes over `lane`, the clone just read from `lanes` for `key`.
    pub(in crate::startup::facade::server) fn new(
        lanes: &'a Mutex<Lanes>,
        key: PeerKey,
        lane: Arc<Lane>,
    ) -> Self {
        Self {
            lanes,
            key,
            lane: Some(lane),
        }
    }

    pub(in crate::startup::facade::server) fn lane(&self) -> &Arc<Lane> {
        self.lane.as_ref().expect("a claim holds its lane")
    }

    /// Frees the slot, unless the key already maps to another lane.
    pub(in crate::startup::facade::server) fn remove(&self) {
        self.lanes
            .lock()
            .expect("the peer lane map lock")
            .remove(self.key, self.lane());
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        let mut lanes = self.lanes.lock().unwrap_or_else(PoisonError::into_inner);
        // Declared after the guard, so this clone is released under the map
        // lock: two calls leaving together cannot both count each other.
        let Some(lane) = self.lane.take() else {
            return;
        };
        // Three holders: the two map entries and this claim.
        if Arc::strong_count(&lane) == 3 && lane.unused() {
            lanes.remove(self.key, &lane);
        }
    }
}
