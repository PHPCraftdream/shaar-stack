//! The attached Client role state and loop (MES-1b, PDN-1): the product Client's dial
//! machinery, a `NativeDialer` under a `StandbyOwner` in signal mode, over the live
//! Server's `NativeDial` from the attach stack, holding ONE attach guard for its whole
//! life. The role builds no composition, endpoint, Mainline node, mapping keeper, punch
//! channel, relay reservation or Yggdrasil standby.

#![forbid(unsafe_code)]

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};

use super::attached::{AttachGuard, AttachedStack};
use crate::identity::PeerKey;
use crate::network::{ForwardError, NativeDial, NetworkError, ServiceStream, Session};
use crate::path::{Dialer, Mode, PathKind, PolicyConfig, Route, StandbyError, StandbyOwner};
use crate::startup::resources::SharedResources;
use crate::startup::role::OpenReply;
use crate::startup::role::dialers::{LaneDial, MissingYggDialer, NativeDialer};

/// The total bound of one open while it waits for a route.
const DIAL_BUDGET: Duration = Duration::from_secs(20);

/// The live attached role: its ONE attach guard, what the live Server lends it, the
/// destination key and the candidate addresses of its lane.
pub(crate) struct AttachedRole {
    /// Held for the whole life of the role; dropping the role drops the stake.
    _guard: AttachGuard,
    dial: NativeDial,
    resources: SharedResources,
    peer: PeerKey,
    addresses: Arc<[SocketAddr]>,
}

impl AttachedRole {
    /// Takes the ONE attach guard and keeps the pre-built dial and the composition handle.
    pub(crate) fn new(stack: AttachedStack, peer: PeerKey, addresses: Vec<SocketAddr>) -> Self {
        let AttachedStack {
            gate,
            dial,
            resources,
            sink: _,
        } = stack;
        let guard = gate.attach();
        Self {
            _guard: guard,
            dial,
            resources,
            peer,
            addresses: addresses.into(),
        }
    }

    /// Runs the attached role until `stop` resolves: the first queued open builds the lane's
    /// standby owner, which finds, watches and re-dials the native path for the life of the
    /// lane; each open answers a stream on the active route with its path kind, or the typed
    /// forwarding error, which is never fatal to the role.
    /// cancel-safe: NO — an in-flight dial or open is abandoned on drop.
    pub(crate) async fn run(
        self,
        requests: mpsc::Receiver<OpenReply>,
        stop: impl Future<Output = ()>,
    ) {
        let Self {
            _guard,
            dial,
            resources,
            peer,
            addresses,
        } = self;
        let peer = peer.to_iroh();
        let (report, refusals) = watch::channel(None);
        let build = move || {
            let lane = LaneDial {
                addresses: Arc::clone(&addresses),
                refusals: report.clone(),
            };
            let native = NativeDialer::attached(dial.clone(), peer, resources.clone(), lane);
            StandbyOwner::new(
                native,
                MissingYggDialer,
                Mode::Signal,
                PolicyConfig::default(),
            )
            .expect("the default path policy is valid")
        };
        serve_opens(requests, stop, refusals, build).await;
    }
}

/// A routed link that the lane opens streams on.
trait LaneLink<S> {
    fn is_open(&self) -> bool;
    async fn open(&self) -> Result<S, ForwardError>;
}

impl LaneLink<ServiceStream> for Session {
    fn is_open(&self) -> bool {
        Session::is_open(self)
    }

    async fn open(&self) -> Result<ServiceStream, ForwardError> {
        self.open_stream().await
    }
}

/// The signal-mode fallback link, never routed.
impl<S> LaneLink<S> for () {
    fn is_open(&self) -> bool {
        false
    }

    async fn open(&self) -> Result<S, ForwardError> {
        Err(ForwardError::PathUnavailable)
    }
}

/// The answer channel of one open.
type Reply<S> = oneshot::Sender<Result<(S, PathKind), ForwardError>>;

/// Serves the lane's opens in order over one standby owner: built at the first open, polled
/// for the life of the lane, dropped once it is spent and built again by the next open.
/// cancel-safe: NO — an in-flight dial or open is abandoned on drop.
async fn serve_opens<S, D, F>(
    mut requests: mpsc::Receiver<Reply<S>>,
    stop: impl Future<Output = ()>,
    mut refusals: watch::Receiver<Option<NetworkError>>,
    mut build: impl FnMut() -> StandbyOwner<D, F>,
) where
    D: Dialer + 'static,
    D::Link: LaneLink<S> + 'static,
    F: Dialer + 'static,
    F::Link: LaneLink<S> + 'static,
{
    let mut stop = std::pin::pin!(stop);
    let mut owner: Option<StandbyOwner<D, F>> = None;
    // The session of the last stream stays while it is open, as a forward of the Client keeps
    // its lease: the owner gives a link up also when only its paths are gone.
    let mut held: Option<Route<D::Link, F::Link>> = None;
    loop {
        let request = tokio::select! {
            biased;
            () = stop.as_mut() => break,
            request = requests.recv() => request,
            () = idle(&mut owner) => continue,
        };
        let Some(reply) = request else { break };
        let answer = tokio::select! {
            biased;
            () = stop.as_mut() => break,
            answer = open_one(&mut owner, &mut held, &mut build, &mut refusals) => answer,
        };
        // No answer drops the reply: the caller reads a closed lane.
        if let Some(answer) = answer {
            let _ = reply.send(answer);
        }
    }
    discard(&mut owner).await;
}

/// Drops the held session once it has ended, which frees its admission slot.
fn release_ended<S, N: LaneLink<S>, Y: LaneLink<S>>(held: &mut Option<Route<N, Y>>) {
    let ended = held.as_ref().is_some_and(|route| match route {
        Route::Native(link) => !link.is_open(),
        Route::Yggdrasil(link) => !link.is_open(),
    });
    if ended {
        *held = None;
    }
}

/// Closes and drops the owner; a cancelled call still releases its links.
async fn discard<D, F>(owner: &mut Option<StandbyOwner<D, F>>)
where
    D: Dialer + 'static,
    D::Link: 'static,
    F: Dialer + 'static,
    F::Link: 'static,
{
    if let Some(mut spent) = owner.take() {
        // Neither dialer of a lane fails its close.
        let _ = spent.close().await;
    }
}

/// Advances the owner while no open waits; a spent one is dropped, so an absent peer costs
/// nothing until the next open. cancel-safe: YES — the progress stays in the owner.
async fn idle<D, F>(owner: &mut Option<StandbyOwner<D, F>>)
where
    D: Dialer + 'static,
    D::Link: 'static,
    F: Dialer + 'static,
    F::Link: 'static,
{
    let Some(live) = owner else {
        return std::future::pending().await;
    };
    if live.follow_observing_route(|_| {}).await.is_err() {
        discard(owner).await;
    }
}

/// One open: a stream on the active route, found or awaited under [`DIAL_BUDGET`]. `None`
/// stands for a closed lane.
async fn open_one<S, D, F>(
    owner: &mut Option<StandbyOwner<D, F>>,
    held: &mut Option<Route<D::Link, F::Link>>,
    build: &mut impl FnMut() -> StandbyOwner<D, F>,
    refusals: &mut watch::Receiver<Option<NetworkError>>,
) -> Option<Result<(S, PathKind), ForwardError>>
where
    D: Dialer + 'static,
    D::Link: LaneLink<S> + 'static,
    F: Dialer + 'static,
    F::Link: LaneLink<S> + 'static,
{
    // A session that ended since the last open is released and dialed anew at once.
    release_ended::<S, _, _>(held);
    let stale = owner
        .as_ref()
        .and_then(StandbyOwner::route)
        .is_some_and(|route| match &route {
            Route::Native(link) => !link.is_open(),
            Route::Yggdrasil(link) => !link.is_open(),
        });
    if stale {
        discard(owner).await;
    }
    let route = match tokio::time::timeout(DIAL_BUDGET, route_of(owner, build, refusals)).await {
        Ok(Ok(route)) => route,
        Ok(Err(error)) => return error.map(Err),
        // The owner stays: its schedule goes on for the next open.
        Err(_) => return Some(Err(ForwardError::Deadline)),
    };
    let (opened, kind, still_open) = match &route {
        Route::Native(link) => (link.open().await, PathKind::Native, link.is_open()),
        Route::Yggdrasil(link) => (link.open().await, PathKind::Yggdrasil, link.is_open()),
    };
    if still_open {
        *held = Some(route);
    } else {
        // Releases the dead session's admission slot before the answer.
        drop(route);
        release_ended::<S, _, _>(held);
        discard(owner).await;
    }
    Some(opened.map(|stream| (stream, kind)))
}

/// The active route of the lane, building an owner when there is none. An owner kept from an
/// earlier open that turns out to be spent is replaced once, so every open gets a whole dial
/// budget unless its own bound ends first. A typed refusal answers at once and drops the
/// owner: nothing retries it until the next open. `Err(None)` is a closed owner.
/// cancel-safe: YES — the progress stays in the owner.
async fn route_of<D, F>(
    owner: &mut Option<StandbyOwner<D, F>>,
    build: &mut impl FnMut() -> StandbyOwner<D, F>,
    refusals: &mut watch::Receiver<Option<NetworkError>>,
) -> Result<Route<D::Link, F::Link>, Option<ForwardError>>
where
    D: Dialer + 'static,
    D::Link: 'static,
    F: Dialer + 'static,
    F::Link: 'static,
{
    // A refusal noted before this open does not answer it.
    refusals.mark_unchanged();
    loop {
        let fresh = owner.is_none();
        let live = owner.get_or_insert_with(&mut *build);
        if let Some(route) = live.route() {
            return Ok(route);
        }
        let advanced = tokio::select! {
            biased;
            Ok(()) = refusals.changed() => None,
            advanced = live.follow_observing_route(|_| {}) => Some(advanced),
        };
        match advanced {
            Some(Ok(_)) => {}
            Some(Err(spent)) => {
                discard(owner).await;
                let error = owner_error(spent);
                if fresh || error.is_none() {
                    return Err(error);
                }
            }
            None => {
                let refused = *refusals.borrow_and_update();
                discard(owner).await;
                return Err(refused.map(forward_error));
            }
        }
    }
}

/// What an open answers when its owner can give no route; `None` is a closed lane.
fn owner_error(spent: StandbyError) -> Option<ForwardError> {
    match spent {
        StandbyError::Exhausted | StandbyError::Unavailable => Some(ForwardError::PathUnavailable),
        StandbyError::Closed => None,
    }
}

/// Maps the native dial's typed failure to the tracked-open forwarding error:
/// a denial stays a denial, a deadline a deadline, a full pool a
/// stream-capacity refusal, and every other failure (a key mismatch included:
/// the address does not lead to the expected peer) is unavailable.
fn forward_error(error: NetworkError) -> ForwardError {
    match error {
        NetworkError::AccessDenied => ForwardError::AccessDenied,
        NetworkError::Deadline => ForwardError::Deadline,
        NetworkError::Capacity => ForwardError::Capacity,
        _ => ForwardError::PathUnavailable,
    }
}

#[cfg(test)]
mod tests;
