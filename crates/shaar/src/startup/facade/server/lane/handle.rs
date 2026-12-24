//! The handle of one started destination lane, and what an ended lane answers.

use std::sync::{Arc, OnceLock};

use tokio::sync::{mpsc, watch};

use super::{OpenReply, PeerError};
use crate::network::{ForwardError, NetworkError};
use crate::startup::facade::{SdkError, StreamPath};

/// The two per-lane signals of one started destination: the bounded open queue
/// and the stop signal that never travels through that queue.
#[derive(Clone)]
pub(in crate::startup::facade::server) struct LaneHandle {
    pub(in crate::startup::facade::server) opens: mpsc::Sender<OpenReply>,
    pub(in crate::startup::facade::server) stop: watch::Sender<bool>,
    /// The path watch of a key-only lane.
    pub(in crate::startup::facade::server) paths: Option<watch::Receiver<Option<StreamPath>>>,
    /// The denial that ended the lane, set before its queue closes.
    denial: Arc<OnceLock<NetworkError>>,
}

impl LaneHandle {
    pub(in crate::startup::facade::server) fn new(
        opens: mpsc::Sender<OpenReply>,
        stop: watch::Sender<bool>,
        paths: Option<watch::Receiver<Option<StreamPath>>>,
    ) -> Self {
        Self {
            opens,
            stop,
            paths,
            denial: Arc::default(),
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
            Some(denial) => SdkError::Network(*denial),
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
    if direct && matches!(found, SdkError::Forward(ForwardError::AccessDenied)) {
        return SdkError::Network(NetworkError::AccessDenied);
    }
    match joined {
        Err(SdkError::Network(NetworkError::AccessDenied)) if direct => {
            SdkError::Network(NetworkError::AccessDenied)
        }
        Err(SdkError::Network(NetworkError::PeerMismatch)) if direct => {
            SdkError::Network(NetworkError::PeerMismatch)
        }
        _ if direct => SdkError::Peer(PeerError::PeerDown),
        _ => SdkError::Closed,
    }
}
