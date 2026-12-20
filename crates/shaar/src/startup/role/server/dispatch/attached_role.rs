//! The attached Client role state and loop (MES-1b): native only, over the
//! live Server's `NativeDial` from the attach stack, holding ONE attach guard
//! for its whole life. The role builds no composition, endpoint, Mainline node,
//! mapping keeper, relay reservation or Yggdrasil standby.

#![forbid(unsafe_code)]

use std::net::SocketAddr;

use tokio::sync::mpsc;

use super::attached::{AttachGuard, AttachedStack};
use crate::identity::PeerKey;
use crate::network::{ForwardError, NativeDial, NetworkError, Session};
use crate::path::PathKind;
use crate::startup::role::OpenReply;

/// The live attached role: its ONE attach guard, the live Server's pre-built
/// native dial handle, the destination and the lazily dialed session.
pub(crate) struct AttachedRole {
    /// Held for the whole life of the role; dropping the role drops the stake.
    _guard: AttachGuard,
    dial: NativeDial,
    peer: PeerKey,
    address: SocketAddr,
    session: Option<Session>,
}

impl AttachedRole {
    /// Takes the ONE attach guard and keeps the pre-built dial; the retained
    /// composition handle is not needed for native-only dialing and drops.
    pub(crate) fn new(stack: AttachedStack, peer: PeerKey, address: SocketAddr) -> Self {
        let AttachedStack {
            gate,
            dial,
            resources: _,
        } = stack;
        let guard = gate.attach();
        Self {
            _guard: guard,
            dial,
            peer,
            address,
            session: None,
        }
    }

    /// Runs the attached role until `stop` resolves: each queued open dials
    /// lazily through the live Server's native stack, reuses the held session
    /// for later opens, and answers `(stream, PathKind::Native)`; a dial or
    /// open failure is the reply's typed error, never fatal to the role.
    /// cancel-safe: NO — an in-flight dial or open is abandoned on drop.
    pub(crate) async fn run(
        mut self,
        mut requests: mpsc::Receiver<OpenReply>,
        stop: impl std::future::Future<Output = ()>,
    ) {
        let mut stop = std::pin::pin!(stop);
        loop {
            let request = tokio::select! {
                biased;
                () = stop.as_mut() => break,
                request = requests.recv() => request,
            };
            let Some(reply) = request else { break };
            let stale = self
                .session
                .as_ref()
                .is_none_or(|session| !session.is_open());
            if stale {
                self.session = None;
                let dialed = tokio::select! {
                    biased;
                    () = stop.as_mut() => break,
                    dialed = self.dial.dial(self.peer, self.address) => dialed,
                };
                match dialed {
                    Ok(session) => self.session = Some(session),
                    Err(error) => {
                        let _ = reply.send(Err(forward_error(error)));
                        continue;
                    }
                }
            }
            let (opened, still_open) = {
                let session = self.session.as_ref().expect("the session is dialed");
                let opened = tokio::select! {
                    biased;
                    () = stop.as_mut() => break,
                    opened = session.open_stream() => opened,
                };
                (opened, session.is_open())
            };
            if !still_open {
                self.session = None;
            }
            let _ = reply.send(opened.map(|stream| (stream, PathKind::Native)));
        }
    }
}

/// Maps the native dial's typed failure to the tracked-open forwarding error:
/// a denial or key mismatch stays a denial, a deadline a deadline, a full pool
/// a stream-capacity refusal, and every other transport failure is unavailable.
fn forward_error(error: NetworkError) -> ForwardError {
    match error {
        NetworkError::AccessDenied | NetworkError::PeerMismatch => ForwardError::AccessDenied,
        NetworkError::Deadline => ForwardError::Deadline,
        NetworkError::Capacity => ForwardError::Capacity,
        _ => ForwardError::PathUnavailable,
    }
}
