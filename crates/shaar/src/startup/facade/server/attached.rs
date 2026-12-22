//! The attached Client role handle (MES-1b): a sibling role under the shared
//! generation that dials ONE key-only destination through the live Server's own
//! `NativeDial` and opens handler streams through a bounded tracked-open
//! channel. Native paths, punched over the Server's punch desk where it runs
//! one, and the Yggdrasil standby over the Server's payload endpoint where it
//! holds one: no second composition, endpoint, mapping keeper, Mainline node,
//! registration of its own, birthday trial or relay.

#![forbid(unsafe_code)]

use std::net::SocketAddr;

use tokio::sync::mpsc;

use super::super::client::{OPEN_QUEUE, tracked_open};
use super::super::runtime::{self, Ready, Running};
use super::super::{OpenedStream, SdkError, WorkRole};
use crate::identity::PeerKey;
use crate::startup::role::OpenReply;
use crate::startup::role::server::dispatch::attached::AttachedStack;
use crate::startup::role::server::dispatch::attached_role::AttachedRole;

/// One attached Client role running in the shared generation (MES-1b).
///
/// `open` queues one tracked open on the role's bounded channel and awaits
/// its typed answer; the role dials through the live Server's native stack
/// and holds ONE attach guard for its whole life, so the Server's joined close
/// waits for this role to stop and join. The handle is `Send`.
pub(crate) struct AttachedClient {
    opener: mpsc::Sender<OpenReply>,
    running: Running<()>,
}

impl AttachedClient {
    /// Starts one attached Client role for the destination `(peer, addresses)`,
    /// under the live Server's `stack`, with `own_key` naming the Client's
    /// work account route; `addresses` are the candidates of every native
    /// attempt, under ONE total bound per open. The role takes its ONE guard
    /// before it announces readiness and holds it until its future ends.
    pub(crate) async fn start(
        stack: AttachedStack,
        own_key: PeerKey,
        peer: PeerKey,
        addresses: Vec<SocketAddr>,
    ) -> Result<Self, SdkError> {
        let (opener, requests) = mpsc::channel::<OpenReply>(OPEN_QUEUE);
        let sink = stack.sink.clone();
        let running = runtime::spawn_with_role(
            "shaar-attached-client",
            sink,
            WorkRole::ClientKeyed { key: own_key },
            move |stop, mut ready: Ready<()>| {
                let role = AttachedRole::new(stack, peer, addresses);
                ready.announce(Ok(()));
                async move {
                    role.run(requests, stop.wait()).await;
                    Ok(())
                }
            },
        )
        .await?;
        Ok(Self { opener, running })
    }

    /// Opens one handler stream to the attached destination and reports the
    /// payload path that carries it; failures are typed as the Client facade's
    /// `SdkError::Forward` or `SdkError::Closed`.
    pub(crate) async fn open(&self) -> Result<OpenedStream, SdkError> {
        let (stream, path) = tracked_open(&self.opener).await?;
        Ok(OpenedStream { stream, path })
    }

    /// Asks the attached role to stop without waiting; combine with
    /// [`Self::wait`] to observe the joined end.
    pub(crate) fn request_stop(&mut self) {
        self.running.request_stop();
    }

    /// Resolves when the attached role is stopped and joined, exactly once.
    pub(crate) async fn wait(&mut self) -> Result<(), SdkError> {
        self.running.wait().await
    }
}
