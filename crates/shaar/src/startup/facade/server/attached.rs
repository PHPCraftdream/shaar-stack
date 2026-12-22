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
use super::super::{OpenedStream, PeerError, SdkError, WorkRole};
use crate::identity::PeerKey;
use crate::startup::role::OpenReply;
use crate::startup::role::server::dispatch::attached::AttachedStack;
use crate::startup::role::server::dispatch::attached_role::AttachedRole;

/// The candidates of a by-key lane whose record lookup answered `looked`. A lane that can
/// stand by over Yggdrasil is built also when the lookup found no record or ended without an
/// answer: it starts without candidates, as the ordinary Client dials its standby whatever
/// its lookup answers. Every other answer stays.
pub(super) fn lane_candidates(
    stack: Option<&AttachedStack>,
    peer: PeerKey,
    looked: Result<Vec<SocketAddr>, SdkError>,
) -> Result<Vec<SocketAddr>, SdkError> {
    let dial = stack.and_then(|stack| stack.standby.as_ref());
    or_standby(dial.is_some_and(|dial| dial.admits(peer)), looked)
}

fn or_standby(
    standby: bool,
    looked: Result<Vec<SocketAddr>, SdkError>,
) -> Result<Vec<SocketAddr>, SdkError> {
    match looked {
        Err(SdkError::Peer(PeerError::NotFound | PeerError::LookupFailed)) if standby => {
            Ok(Vec::new())
        }
        looked => looked,
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_lane_with_a_standby_is_built_without_a_record() {
        for missing in [PeerError::NotFound, PeerError::LookupFailed] {
            let looked = or_standby(true, Err(SdkError::Peer(missing)));
            assert!(matches!(looked, Ok(candidates) if candidates.is_empty()));
            let looked = or_standby(false, Err(SdkError::Peer(missing)));
            assert!(matches!(looked, Err(SdkError::Peer(error)) if error == missing));
        }
        let closed = or_standby(true, Err(SdkError::Closed));
        assert!(matches!(closed, Err(SdkError::Closed)));
        let found = vec![SocketAddr::from(([127, 0, 0, 1], 9))];
        assert_eq!(or_standby(true, Ok(found.clone())).ok(), Some(found));
    }
}
