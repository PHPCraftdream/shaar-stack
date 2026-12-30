//! Bounded control requests serviced by the same owner as stream opens.

use tokio::sync::{mpsc, oneshot};

use super::{ErasedClientOwner, PathKind, StartupError};
use crate::ConnectionActionError as Error;
use crate::startup::facade::server::valid_close_reason;
use crate::startup::facade::{RunningClient, StreamPath};

type Reply = oneshot::Sender<Result<(), Error>>;

#[derive(Debug)]
pub(in crate::startup) enum ClientAction {
    TryDirect(Reply),
    Prefer(Option<PathKind>, Reply),
    Disconnect(String, tokio::sync::watch::Sender<()>, Reply),
}

/// Retained across cancelled run waiters. Weak references let a superseded
/// session retire as soon as its last forwarding worker finishes.
pub(crate) struct Inbox {
    receiver: mpsc::Receiver<ClientAction>,
    sessions: Vec<std::sync::Weak<super::Session>>,
}

impl From<mpsc::Receiver<ClientAction>> for Inbox {
    fn from(receiver: mpsc::Receiver<ClientAction>) -> Self {
        Self {
            receiver,
            sessions: Vec::new(),
        }
    }
}

impl Inbox {
    pub(in crate::startup::role::client) fn remember<T: 'static>(
        &mut self,
        link: &std::sync::Arc<T>,
    ) {
        use std::sync::Arc;

        // Capture the concrete session before erasing the forwarding lease.
        let Some(session) = (link as &dyn std::any::Any).downcast_ref::<Arc<super::Session>>()
        else {
            return;
        };
        self.sessions.retain(|old| old.strong_count() != 0);
        let weak = Arc::downgrade(session);
        if !self.sessions.iter().any(|old| old.ptr_eq(&weak)) {
            self.sessions.push(weak);
        }
    }

    pub(super) fn close_routes(&mut self, reason: &str) {
        for session in self.sessions.drain(..).filter_map(|link| link.upgrade()) {
            session.close_handle().close(0u32.into(), reason.as_bytes());
        }
    }
}

pub(super) async fn next(rx: &mut Option<Inbox>) -> Option<ClientAction> {
    match rx {
        Some(rx) => rx.receiver.recv().await,
        None => std::future::pending().await,
    }
}

impl ClientAction {
    pub(in crate::startup) fn interrupt_opens(&self) -> bool {
        if let Self::Disconnect(_, signal, _) = self {
            signal.send_replace(());
            return true;
        }
        false
    }

    pub(super) async fn apply(self, owner: &mut dyn ErasedClientOwner) -> impl FnOnce() {
        let (reply, result) = match self {
            Self::TryDirect(reply) => (reply, owner.try_direct()),
            Self::Prefer(kind, reply) => (reply, owner.prefer(kind)),
            Self::Disconnect(reason, _, reply) => (reply, owner.disconnect(&reason).await),
        };
        move || {
            let _ = reply.send(result);
        }
    }
}

impl RunningClient {
    async fn send_action(&self, make: impl FnOnce(Reply) -> ClientAction) -> Result<(), Error> {
        use mpsc::error::TrySendError;
        let sender = self.action_sender()?;
        let (reply, answer) = oneshot::channel();
        sender.try_send(make(reply)).map_err(|error| match error {
            TrySendError::Full(_) => Error::Busy,
            TrySendError::Closed(_) => Error::Ended,
        })?;
        answer.await.unwrap_or(Err(Error::Ended))
    }

    /// Request a paced native attempt without waiting for the dial to finish.
    pub async fn try_direct(&self) -> Result<(), Error> {
        self.send_action(ClientAction::TryDirect).await
    }

    /// Prefer a path for new streams without moving existing streams.
    pub async fn prefer(&self, path: StreamPath) -> Result<(), Error> {
        let kind = match path {
            StreamPath::Native => PathKind::Native,
            StreamPath::YggdrasilStandby => PathKind::Yggdrasil,
            StreamPath::GenericBackup => return Err(Error::UnsupportedPath),
        };
        self.send_action(|reply| ClientAction::Prefer(Some(kind), reply))
            .await
    }

    /// Restore automatic selection for new streams.
    pub async fn prefer_automatic(&self) -> Result<(), Error> {
        self.send_action(|reply| ClientAction::Prefer(None, reply))
            .await
    }

    /// Disconnect without stopping the Client. The next open can redial. Send
    /// the printable ASCII reason to the peer on connected paths.
    pub async fn close(&self, reason: &str) -> Result<(), Error> {
        if !valid_close_reason(reason) {
            return Err(Error::InvalidReason);
        }
        self.send_action(|reply| {
            ClientAction::Disconnect(reason.to_owned(), self.disconnected.clone(), reply)
        })
        .await
    }
}

impl super::ClientRole {
    pub(crate) async fn run_with_openings(
        &mut self,
        openings: Option<tokio::sync::mpsc::Receiver<super::OpenReply>>,
        denied: Option<&std::sync::atomic::AtomicBool>,
        shutdown: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    ) -> Result<(), StartupError> {
        self.run_with_openings_and_actions(openings, None, denied, shutdown)
            .await
    }
}
