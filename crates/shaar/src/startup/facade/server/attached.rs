//! The attached Client role handle (MES-1b): a sibling role under the shared
//! generation that dials ONE key-only destination through the live Server's own
//! `NativeDial` and opens handler streams through a bounded tracked-open
//! channel. Native paths, punched over the Server's punch desk where it runs
//! one, and the Yggdrasil standby over the Server's payload endpoint where it
//! holds one: no second composition, endpoint, mapping keeper, Mainline node,
//! registration of its own or relay. The birthday trial follows a failed punch (PDN-4).

#![forbid(unsafe_code)]

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;

use tokio::sync::{mpsc, watch};

use super::super::client::{OPEN_QUEUE, tracked_open};
use super::super::runtime::{self, Ready, Running};
use super::super::{OpenedStream, PeerError, SdkError, StreamPath, WorkRole};
use crate::identity::PeerKey;
use crate::network::ForwardError;
use crate::startup::role::LaneAddresses;
use crate::startup::role::OpenReply;
use crate::startup::role::server::dispatch::attached::AttachedStack;
use crate::startup::role::server::dispatch::attached_role::AttachedRole;

/// The record lookup of a by-key lane that can stand by over Yggdrasil. Such a lane is built
/// without waiting for it, so that the standby does not: the answer feeds the lane's
/// addresses, and a lane whose lookup found none and whose first open found no route does not
/// stay.
pub(super) struct Search {
    addresses: LaneAddresses,
    /// `None` once it has answered.
    lookup: Option<Looking>,
    missed: Option<PeerError>,
    routed: bool,
    /// An open was answered without a route.
    failed: bool,
}

/// The running lookup of a [`Search`].
pub(super) type Looking = Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, SdkError>> + Send>>;

impl Search {
    pub(super) fn new(addresses: LaneAddresses, lookup: Looking) -> Self {
        Self {
            addresses,
            lookup: Some(lookup),
            missed: None,
            routed: false,
            failed: false,
        }
    }

    pub(super) fn is_looking(&self) -> bool {
        self.lookup.is_some()
    }

    /// Resolves once, when the lookup answers; never after that. cancel-safe: YES — the
    /// lookup stays.
    pub(super) async fn answered(&mut self) {
        let Some(lookup) = self.lookup.as_mut() else {
            return std::future::pending().await;
        };
        let looked = lookup.as_mut().await;
        self.lookup = None;
        if let Err(SdkError::Peer(missed)) = &looked {
            self.missed = Some(*missed);
        }
        self.addresses.found(looked.unwrap_or_default());
    }

    /// Whether the answer gave addresses.
    pub(super) fn found(&self) -> bool {
        !self.addresses.is_missing()
    }

    pub(super) fn route_found(&mut self) {
        self.routed = true;
    }

    pub(super) fn open_failed(&mut self) {
        self.failed = true;
    }

    /// Whether an open was already answered without a route and the lookup has since found no
    /// record: a typed refusal does not wait for the lookup.
    pub(super) fn failed_without_record(&self) -> bool {
        self.failed && self.missed().is_some()
    }

    /// Why the lookup gave none, for a lane that has had no route.
    pub(super) fn missed(&self) -> Option<PeerError> {
        self.missed.filter(|_| !self.routed)
    }

    /// Whether the lane goes when its caller gives up: it has had no route and no record.
    pub(super) fn forsaken(&self) -> bool {
        !self.routed && (self.is_looking() || self.missed.is_some())
    }
}

/// Whether an open ended because no path answered: the record may change that.
pub(super) fn unanswered(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Forward(ForwardError::PathUnavailable | ForwardError::Deadline)
    )
}

/// Whether an open failed without a route: unanswered, or refused with a typed answer.
pub(super) fn no_route(error: &SdkError) -> bool {
    let refused = matches!(
        error,
        SdkError::AccessDenied | SdkError::Forward(ForwardError::Capacity)
    );
    refused || unanswered(error)
}

/// What an open of a lane that goes for want of a record answers: the lookup's own answer,
/// but a typed refusal stays what it is.
pub(super) fn unfound_answer(error: &SdkError, missed: PeerError) -> SdkError {
    match error {
        SdkError::AccessDenied => SdkError::AccessDenied,
        SdkError::Forward(ForwardError::Capacity) => SdkError::Forward(ForwardError::Capacity),
        _ => SdkError::Peer(missed),
    }
}

/// Commands for an existing owner; none creates a lane.
pub(in crate::startup) enum Action {
    TryDirect,
    Prefer(Option<crate::path::PathKind>),
    Disconnect(String),
}

pub(in crate::startup) type Request = (
    Action,
    tokio::sync::oneshot::Sender<Result<(), crate::ConnectionActionError>>,
);

/// One attached Client role running in the shared generation (MES-1b).
///
/// `open` queues one tracked open on the role's bounded channel and awaits
/// its typed answer; the role dials through the live Server's native stack
/// and holds ONE attach guard for its whole life, so the Server's joined close
/// waits for this role to stop and join. The handle is `Send`.
pub(crate) struct AttachedClient {
    pub(super) actions: mpsc::Sender<Request>,
    opener: mpsc::Sender<OpenReply>,
    /// The path a new stream would take now; closed once the role ends.
    paths: watch::Receiver<Option<StreamPath>>,
    connection_observer: crate::network::ConnectionObserver,
    running: Running<()>,
    #[cfg(test)]
    pub(super) policy: crate::path::PolicyConfig,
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
        addresses: impl Into<LaneAddresses>,
    ) -> Result<Self, SdkError> {
        let addresses = addresses.into();
        let (opener, requests) = mpsc::channel::<OpenReply>(OPEN_QUEUE);
        let (actions, inbox) = mpsc::channel(OPEN_QUEUE);
        let (told, paths) = watch::channel(None);
        let (connections, rx) = watch::channel((None, Vec::new()));
        let history = stack.dial.history(peer);
        let connection_observer = crate::network::ConnectionObserver::dynamic_with_history(
            move || {
                if rx.has_changed().is_err() {
                    None
                } else {
                    Some(rx.borrow().clone())
                }
            },
            history,
        );
        let sink = stack.sink.clone();
        #[cfg(test)]
        let policy = stack.policy;
        let running = runtime::spawn_with_role(
            "shaar-attached-client",
            sink,
            WorkRole::ClientKeyed { key: own_key },
            move |stop, mut ready: Ready<()>| {
                let role = AttachedRole::new(stack, peer, addresses);
                ready.announce(Ok(()));
                async move {
                    role.run(requests, inbox, stop.wait(), told, connections)
                        .await;
                    Ok(())
                }
            },
        )
        .await?;
        Ok(Self {
            opener,
            actions,
            paths,
            connection_observer,
            running,
            #[cfg(test)]
            policy,
        })
    }

    /// The watch of the path a new stream to this destination would take.
    pub(super) fn paths(&self) -> watch::Receiver<Option<StreamPath>> {
        self.paths.clone()
    }

    /// The live connections held by this attached lane.
    pub(super) fn connection_observer(&self) -> crate::network::ConnectionObserver {
        self.connection_observer.clone()
    }

    /// Opens one handler stream to the attached destination and reports the
    /// payload path that carries it; failures are typed as the Client facade's
    /// `SdkError::Forward`, `SdkError::AccessDenied` or `SdkError::Closed`.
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
impl AttachedClient {
    /// The same client with a route that stands.
    pub(super) fn with_path(mut self, path: StreamPath) -> Self {
        self.paths = watch::channel(Some(path)).1;
        self
    }

    /// A client whose role answers every open with `refusal` and dials nothing.
    pub(super) async fn refusing(refusal: ForwardError) -> Self {
        let (opener, mut requests) = mpsc::channel::<OpenReply>(OPEN_QUEUE);
        let (actions, _) = mpsc::channel(1);
        let role = move |stop: runtime::Stop, mut ready: Ready<()>| {
            ready.announce(Ok(()));
            async move {
                let answer = async {
                    while let Some(reply) = requests.recv().await {
                        let _ = reply.send(Err(refusal));
                    }
                };
                tokio::select! {
                    () = stop.wait() => {}
                    () = answer => {}
                }
                Ok(())
            }
        };
        let running = runtime::spawn("shaar-refusing-client", None, role)
            .await
            .expect("the scripted role starts");
        let paths = watch::channel(None).1;
        let connection_observer = crate::network::ConnectionObserver::dynamic(|| None);
        Self {
            opener,
            actions,
            paths,
            connection_observer,
            running,
            policy: crate::path::PolicyConfig::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_missed_lookup_counts_only_for_a_lane_without_a_route() {
        let addresses = LaneAddresses::looking();
        let lookup = std::future::ready(Err(SdkError::Peer(PeerError::NotFound)));
        let mut search = Search::new(addresses.clone(), Box::pin(lookup));
        assert!(search.is_looking() && search.forsaken() && search.missed().is_none());
        search.answered().await;
        assert!(!search.is_looking() && !search.found() && search.forsaken());
        assert_eq!(search.missed(), Some(PeerError::NotFound));
        assert!(futures::poll!(Box::pin(search.answered())).is_pending());
        assert!(!search.failed_without_record());
        search.open_failed();
        assert!(search.failed_without_record());
        search.route_found();
        assert!(search.missed().is_none() && !search.forsaken());
        assert!(!search.failed_without_record());

        let lookup = std::future::ready(Ok(vec![SocketAddr::from(([127, 0, 0, 1], 9))]));
        let mut search = Search::new(addresses, Box::pin(lookup));
        search.answered().await;
        assert!(search.found() && search.missed().is_none() && !search.forsaken());
    }

    #[test]
    fn an_unfound_lane_answers_the_lookup_and_keeps_a_typed_refusal() {
        let missed = PeerError::LookupFailed;
        for error in [ForwardError::PathUnavailable, ForwardError::Deadline] {
            let error = SdkError::Forward(error);
            assert!(no_route(&error));
            let answer = unfound_answer(&error, missed);
            assert!(matches!(answer, SdkError::Peer(kept) if kept == missed));
        }
        for refusal in [ForwardError::AccessDenied, ForwardError::Capacity] {
            let error = SdkError::from(refusal);
            assert!(no_route(&error) && !unanswered(&error), "answered at once");
            let answer = unfound_answer(&error, missed);
            assert_eq!(answer.to_string(), error.to_string());
        }
        assert!(!no_route(&SdkError::Forward(ForwardError::LimitReached)));
        assert!(!no_route(&SdkError::Closed));
    }
}
