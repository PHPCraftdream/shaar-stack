//! The attached Client role state and loop (MES-1b, PDN-1): the product Client's dial
//! machinery, a `NativeDialer` under a `StandbyOwner`, over the live Server's `NativeDial`
//! from the attach stack, holding ONE attach guard for its whole life. Where the Server
//! runs a punch desk, the role claims the link of its peer on it and punches over that
//! (PDN-2). Where the Server holds a Yggdrasil payload endpoint, the role claims the
//! payload binding of its peer and stands by over it, while the native path is missing and
//! until a new native link has stayed up for the stable hold (PDN-3). An open that took a native link which dies under it moves to that standby once the
//! owner routes to it. A lane whose record lookup still runs, or answered none, dials that
//! standby beside its first native attempt. A native attempt that reaches nothing and a lost
//! native link ask for another record lookup (PDN-8); the Peer's lanes queue for these, with a
//! rest between.
//! The lane's path watch is told the path a new stream would take.
//! The role builds no composition, endpoint, Mainline node, mapping keeper, registration of
//! its own or relay reservation. Its birthday trials end with it (PDN-4).

#![forbid(unsafe_code)]

use std::future::Future;
use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::time::Instant;

use super::attached::{AttachGuard, AttachedStack, owner_error};
use crate::identity::PeerKey;
use crate::network::{ForwardError, KeyPause, NativeDial, NetworkError, YggClaim, YggDial};
use crate::path::{Dialer, Mode, PathKind, PolicyConfig, Route, StandbyError, StandbyOwner};
use crate::startup::facade::StreamPath;
use crate::startup::facade::server::attached::{Action, Request};
use crate::startup::resources::SharedResources;
use crate::startup::role::OpenReply;
use crate::startup::role::client::route_link::{
    HELD_SESSIONS, Held, LaneLink, LaneStream, Refreshes, denial_ends, end_of, ends_owner,
    same_session, state_of,
};
use crate::startup::role::dialers::{LaneAddresses, LaneDial, LaneYgg, NativeDialer};
use crate::startup::role::server_close::DeskClaim;

/// The total bound of one open while it waits for a route.
const DIAL_BUDGET: Duration = Duration::from_secs(20);

/// The least time between two lookups that a lane makes again, and the most that it grows to
/// while the addresses it knows reach nothing.
const RELOOKUP_PAUSE: Duration = Duration::from_secs(10);
const RELOOKUP_CAP: Duration = Duration::from_secs(120);

/// The live attached role: its ONE attach guard, what the live Server lends it, the
/// destination key and the candidate addresses of its lane.
pub(crate) struct AttachedRole {
    /// Held for the whole life of the role; dropping the role drops the stake.
    _guard: AttachGuard,
    dial: NativeDial,
    resources: SharedResources,
    peer: PeerKey,
    addresses: LaneAddresses,
    /// The turn that the record lookups of one Peer take.
    turn: Arc<Semaphore>,
    /// The rest between the refresh walks of that Peer's lanes.
    refreshes: Arc<Refreshes>,
    /// The hold on the peer's punch link, released with the role.
    claim: Option<DeskClaim>,
    /// The hold on the peer's payload binding and the dial side that uses it.
    standby: Option<(YggClaim, YggDial)>,
    policy: PolicyConfig,
    pause: KeyPause,
}

impl AttachedRole {
    /// Takes the ONE attach guard, keeps the pre-built dial and the composition handle and
    /// claims the peer's punch link and payload binding.
    pub(crate) fn new(stack: AttachedStack, peer: PeerKey, addresses: LaneAddresses) -> Self {
        let AttachedStack {
            gate,
            dial,
            resources,
            sink: _,
            desk,
            standby,
            turn,
            refreshes,
            policy,
            allowlist,
        } = stack;
        let guard = gate.attach();
        Self {
            _guard: guard,
            dial,
            resources,
            peer,
            addresses,
            turn,
            refreshes,
            claim: desk.map(|desk| desk.claim(peer)),
            standby: standby.map(|dial| (dial.claim(peer.to_iroh()), dial)),
            policy,
            pause: KeyPause::new(allowlist, peer),
        }
    }

    /// Runs the attached role until `stop` resolves: the first queued open builds the lane's
    /// standby owner, which finds, watches and re-dials the native path for the life of the
    /// lane; each open answers a stream on the active route with its path kind, or the typed
    /// forwarding error, which is never fatal to the role. With a standby, the fallback is
    /// dialed only once a native attempt has failed or the native link is lost; while no
    /// address is known it is dialed at once, and carries payload once the first native
    /// attempt has ended. `paths` is told of every change of the route and closes with the role.
    /// cancel-safe: NO — an in-flight dial or open is abandoned on drop.
    pub(crate) async fn run(
        self,
        requests: mpsc::Receiver<OpenReply>,
        actions: mpsc::Receiver<Request>,
        stop: impl Future<Output = ()>,
        paths: watch::Sender<Option<StreamPath>>,
        connections: watch::Sender<crate::network::RouteLinks>,
    ) {
        let Self {
            _guard,
            dial,
            resources,
            peer,
            addresses,
            turn,
            refreshes,
            claim,
            standby,
            policy,
            pause,
        } = self;
        let peer = peer.to_iroh();
        let trials = claim.as_ref().map(DeskClaim::trials);
        let (report, refusals) = watch::channel(None);
        let (known, lookups) = (addresses.clone(), resources.clone());
        let build_connections = connections.clone();
        let build = move || {
            let early = addresses.is_missing();
            let lane = LaneDial {
                addresses: addresses.clone(),
                refusals: report.clone(),
                denied: false,
                informed: false,
            };
            // A link per owner; the claim goes with the builder, when the role ends.
            let punch = claim.as_ref().map(DeskClaim::link);
            let native = NativeDialer::attached(dial.clone(), peer, resources.clone(), lane, punch);
            let (ygg, mode) = match &standby {
                Some((_, dial)) => (Some(dial.clone()), Mode::Standby),
                None => (None, Mode::Signal),
            };
            let ygg = LaneYgg::new(ygg, peer, report.clone());
            let mut owner = StandbyOwner::new(native, ygg, mode, policy)
                .expect("the default path policy is valid")
                .on_demand();
            owner.install_connections(
                build_connections.clone(),
                crate::network::Session::connection_observer,
                crate::network::Session::connection_observer,
            );
            if early { owner.before_native() } else { owner }
        };
        let finding = known.find(RELOOKUP_PAUSE, RELOOKUP_CAP, || {
            refreshes.relookup(&turn, &lookups, peer, known.withdrawn())
        });
        tokio::select! {
            () = serve_opens(requests, actions, stop, refusals, build, paths, pause) => {}
            () = finding => {}
        }
        if let Some(trials) = trials {
            trials.close().await;
        }
    }
}

/// Lane actions outlive individual dial owners.
struct Controls {
    inbox: mpsc::Receiver<Request>,
    saved: crate::path::ActionState,
    closing: Option<(
        String,
        oneshot::Sender<Result<(), crate::ConnectionActionError>>,
    )>,
}

impl Controls {
    fn new(inbox: mpsc::Receiver<Request>) -> Self {
        Self {
            inbox,
            saved: Default::default(),
            closing: None,
        }
    }

    // Only disconnect interrupts an open. The caller releases its reply and route lease
    // before joining the dialers, even if disconnect itself has to wait.
    fn apply<D, F>(
        &mut self,
        (action, reply): Request,
        owner: &mut Option<StandbyOwner<D, F>>,
        paths: &watch::Sender<Option<StreamPath>>,
    ) -> bool
    where
        D: Dialer + 'static,
        D::Link: 'static,
        F: Dialer + 'static,
        F::Link: 'static,
    {
        if reply.is_closed() {
            return false;
        }
        let result = match (action, owner.as_mut()) {
            (Action::Disconnect(reason), _) => {
                report(paths, None);
                self.closing = Some((reason, reply));
                return true;
            }
            (_, None) => Err(crate::ConnectionActionError::NotConnected),
            (Action::TryDirect, Some(live)) => live.try_direct(),
            (Action::Prefer(kind), Some(live)) => {
                let result = live.prefer(kind);
                report(paths, live.active());
                result
            }
        };
        // Snapshot at mutation, not teardown: even an abandoned discard or stale link
        // must leave the next owner with the same preference and request window.
        if let Some(live) = owner {
            self.saved = live.action_state();
        }
        let _ = reply.send(result);
        false
    }
}

/// The answer channel of one open.
type Reply<S> = oneshot::Sender<Result<(S, PathKind), ForwardError>>;

/// Serves the lane's opens in order over one standby owner: built at the first open, polled
/// for the life of the lane, dropped once it is spent or refused and built again by the next
/// open.
/// cancel-safe: NO — an in-flight dial or open is abandoned on drop.
async fn serve_opens<S, D, F>(
    mut requests: mpsc::Receiver<Reply<S>>,
    actions: mpsc::Receiver<Request>,
    stop: impl Future<Output = ()>,
    mut refusals: watch::Receiver<Option<NetworkError>>,
    mut build: impl FnMut() -> StandbyOwner<D, F>,
    paths: watch::Sender<Option<StreamPath>>,
    mut pause: KeyPause,
) where
    D: Dialer + 'static,
    D::Link: LaneStream<S> + 'static,
    F: Dialer + 'static,
    F::Link: LaneStream<S> + 'static,
{
    let mut stop = std::pin::pin!(stop);
    let mut owner: Option<StandbyOwner<D, F>> = None;
    let mut held: Held<D::Link, F::Link> = Held(Vec::with_capacity(HELD_SESSIONS));
    let mut controls = Controls::new(actions);
    // An owner given up by a pause, which the resume builds again.
    let mut redial = false;
    loop {
        if let Some((reason, reply)) = controls.closing.take() {
            // Drop queued opens from the owner being closed before acknowledging.
            while let Ok(queued) = requests.try_recv() {
                let _ = queued.send(Err(ForwardError::PeerClosed));
            }
            // Superseded sessions can outlive even the owner that dialed them.
            for kept in &held.0 {
                match &kept.route {
                    Route::Native(link) => D::disconnect_link(link, reason.as_bytes()),
                    Route::Yggdrasil(link) => F::disconnect_link(link, reason.as_bytes()),
                }
            }
            let result = match owner.take() {
                Some(mut live) => tokio::select! {
                    () = stop.as_mut() => break,
                    result = live.disconnect(&reason) => result,
                },
                None if held.0.is_empty() => Err(crate::ConnectionActionError::Ended),
                None => Ok(()),
            };
            held.0.clear();
            redial = false;
            let _ = reply.send(result);
        }
        if redial && !pause.is_on() {
            redial = false;
            owner.get_or_insert_with(|| built(&mut build, &controls));
        }
        let request = tokio::select! {
            biased;
            () = stop.as_mut() => break,
            Some(command) = controls.inbox.recv() => {
                controls.apply(command, &mut owner, &paths);
                continue;
            }
            request = requests.recv() => request,
            () = idle(&mut owner, &mut held, &mut refusals, &paths, &mut pause, &mut redial) => continue,
        };
        let Some(mut reply) = request else { break };
        // A caller that gave up while its open waited costs nothing.
        if reply.is_closed() {
            continue;
        }
        let answer = tokio::select! {
            biased;
            () = stop.as_mut() => break,
            // The open is given up with its caller; the owner keeps its progress.
            () = reply.closed() => continue,
            () = pause.turns(true) => {
                let _ = reply.send(Err(ForwardError::PathUnavailable));
                continue;
            }
            answer = open_one(
                &mut owner, &mut held, &mut build, &mut refusals, &paths, &mut controls,
            ) => answer,
        };
        // No answer drops the reply: the caller reads a closed lane.
        if let Some(answer) = answer {
            let _ = reply.send(answer);
        }
    }
    // Release queued callers before waiting for dialer teardown.
    drop(controls);
    discard(&mut owner, &paths).await;
}

/// Tells the path watch the path a new stream would take now, only when that changed.
fn report(paths: &watch::Sender<Option<StreamPath>>, path: Option<PathKind>) {
    let path = path.map(StreamPath::from_kind);
    paths.send_if_modified(|told| std::mem::replace(told, path) != path);
}

/// Closes and drops the owner, whose routes are told as given up first; a cancelled call
/// still releases its links.
async fn discard<D, F>(
    owner: &mut Option<StandbyOwner<D, F>>,
    paths: &watch::Sender<Option<StreamPath>>,
) where
    D: Dialer + 'static,
    D::Link: 'static,
    F: Dialer + 'static,
    F::Link: 'static,
{
    report(paths, None);
    if let Some(mut spent) = owner.take() {
        // Neither dialer of a lane fails its close.
        let _ = spent.close().await;
    }
}

/// Advances the owner, if there is one. cancel-safe: YES — the progress stays in the owner.
async fn follow<D, F>(
    owner: &mut Option<StandbyOwner<D, F>>,
    paths: &watch::Sender<Option<StreamPath>>,
) -> Result<PathKind, StandbyError>
where
    D: Dialer + 'static,
    D::Link: 'static,
    F: Dialer + 'static,
    F::Link: 'static,
{
    match owner {
        Some(live) => {
            live.follow_observing_route(|path| report(paths, path))
                .await
        }
        None => std::future::pending().await,
    }
}

/// One wait while no open does: advances the owner and releases the held sessions that end.
/// The owner is dropped once it is spent, so an absent peer costs nothing until the next open,
/// and on a refusal, so a peer that refused is not dialed again until then. While the contact
/// is paused the owner does not advance, so nothing is dialed: it stays with a route that is
/// open, and without one it goes, with `redial` set for the resume.
/// cancel-safe: YES — the progress stays in the owner.
async fn idle<D, F>(
    owner: &mut Option<StandbyOwner<D, F>>,
    held: &mut Held<D::Link, F::Link>,
    refusals: &mut watch::Receiver<Option<NetworkError>>,
    paths: &watch::Sender<Option<StreamPath>>,
    pause: &mut KeyPause,
    redial: &mut bool,
) where
    D: Dialer + 'static,
    D::Link: LaneLink + 'static,
    F: Dialer + 'static,
    F::Link: LaneLink + 'static,
{
    // Ended sessions leave first. A session the owner dialed since the last stream takes a
    // place too, before it has served anything.
    if denial_ends(held.release_ended(), owner) {
        return discard(owner, paths).await;
    }
    let route = owner.as_ref().and_then(StandbyOwner::route);
    if let Some(route) = &route {
        held.make_room(route);
    }
    let paused = pause.is_on();
    if paused && owner.is_some() && !route.as_ref().is_some_and(|route| state_of(route).0) {
        drop(route);
        *redial = true;
        return discard(owner, paths).await;
    }
    // Held over the wait only in a pause: otherwise the owner alone decides how long it lives.
    let standing = route.filter(|_| paused);
    let standing_ended = async {
        match &standing {
            Some(route) => end_of(route).await,
            None => std::future::pending().await,
        }
    };
    let spent = tokio::select! {
        biased;
        Ok(()) = refusals.changed() => ends_owner(*refusals.borrow_and_update(), owner),
        () = held.ended() => denial_ends(held.release_ended(), owner),
        () = pause.turns(!paused) => false,
        () = standing_ended => false,
        advanced = follow(owner, paths), if !paused => advanced.is_err(),
    };
    if spent {
        discard(owner, paths).await;
    }
}

/// One open: a stream on the active route, found or awaited under [`DIAL_BUDGET`]. Under a
/// standby, an open that its native link cannot answer any more is made again on the owner's
/// next route. `None` stands for a closed lane.
async fn open_one<S, D, F>(
    owner: &mut Option<StandbyOwner<D, F>>,
    held: &mut Held<D::Link, F::Link>,
    build: &mut impl FnMut() -> StandbyOwner<D, F>,
    refusals: &mut watch::Receiver<Option<NetworkError>>,
    paths: &watch::Sender<Option<StreamPath>>,
    controls: &mut Controls,
) -> Option<Result<(S, PathKind), ForwardError>>
where
    D: Dialer + 'static,
    D::Link: LaneStream<S> + 'static,
    F: Dialer + 'static,
    F::Link: LaneStream<S> + 'static,
{
    // A refusal that the idle wait has not taken yet ends the kept owner all the same: this
    // open dials afresh and hears the peer's present answer.
    let noted = refusals.has_changed().unwrap_or(false) && ends_owner(*refusals.borrow(), owner);
    let refused = denial_ends(held.release_ended(), owner) || noted;
    refusals.mark_unchanged();
    // A session that ended since the last open is dialed anew at once.
    let stale = owner
        .as_ref()
        .and_then(StandbyOwner::route)
        .is_some_and(|route| !state_of(&route).0);
    if refused || stale {
        discard(owner, paths).await;
    }
    // A new stream may shorten the wait of a kept owner for its next direct attempt.
    if let Some(live) = owner.as_mut() {
        live.stream_opened();
    }
    let deadline = Instant::now() + DIAL_BUDGET;
    // The native link that the last open of this call was given up on.
    let mut left = None;
    loop {
        let routed = route_of(owner, build, refusals, paths, left.as_ref(), controls);
        let route = match tokio::time::timeout_at(deadline, routed).await {
            Ok(Ok(route)) => route,
            Ok(Err(error)) => return error.map(Err),
            // The owner stays: its schedule goes on for the next open. A refusal noted in this
            // very poll stays unread for the idle wait.
            Err(_) => return Some(Err(ForwardError::Deadline)),
        };
        // What was noted on the way to this route is spent with it.
        refusals.mark_unchanged();
        let users = held.users(&route);
        let opening = open_on(&route, users.subscribe(), owner, paths, controls);
        // An open made again is cut at the dial deadline; the first has its own setup bound.
        let opened = match left {
            Some(_) => tokio::time::timeout_at(deadline, opening)
                .await
                .unwrap_or(Some(Err(ForwardError::Deadline))),
            None => opening.await,
        };
        let Some(opened) = opened else {
            // Keep the lane alive: a dropped reply means the whole role ended.
            if let Some((reason, _)) = controls.closing.as_ref() {
                match &route {
                    Route::Native(link) => D::disconnect_link(link, reason.as_bytes()),
                    Route::Yggdrasil(link) => F::disconnect_link(link, reason.as_bytes()),
                }
                return Some(Err(ForwardError::PeerClosed));
            }
            // Neither the session given up nor its slot is held over the wait for a route.
            if let Route::Native(link) = &route {
                left = Some(Arc::downgrade(link));
            }
            drop(route);
            let denied = denial_ends(held.release_ended(), owner);
            // A refusal noted while the open was pending answers it.
            let noted =
                refusals.has_changed().unwrap_or(false) && ends_owner(*refusals.borrow(), owner);
            if noted || denied {
                discard(owner, paths).await;
            }
            if noted {
                return (*refusals.borrow_and_update()).map(forward_error).map(Err);
            }
            continue;
        };
        let kind = match &route {
            Route::Native(_) => PathKind::Native,
            Route::Yggdrasil(_) => PathKind::Yggdrasil,
        };
        if state_of(&route).0 {
            held.keep(route, users);
        } else {
            // The owner may have moved to another session since; only its own dead one ends it.
            let current = owner.as_ref().and_then(StandbyOwner::route);
            let stands = current
                .is_some_and(|current| state_of(&current).0 && !same_session(&route, &current));
            drop(route);
            held.release_ended();
            if !stands {
                discard(owner, paths).await;
            }
        }
        return Some(opened.map(|stream| (stream, kind)));
    }
}

/// The open on the link of `route`; a native one that a standby backs is opened beside the
/// owner, and answers `None` once it cannot be answered there, since the owner moved to another
/// route or the link fell silent. The standby carries nothing before the owner routes to it.
/// Trade-offs: an open given up may have reached the peer, which then sees a stream without a
/// payload; with neither path, the call may wait to its dial deadline.
/// cancel-safe: NO — the open is abandoned on drop; the owner keeps its progress.
async fn open_on<S, D, F>(
    route: &Route<D::Link, F::Link>,
    user: watch::Receiver<()>,
    owner: &mut Option<StandbyOwner<D, F>>,
    paths: &watch::Sender<Option<StreamPath>>,
    controls: &mut Controls,
) -> Option<Result<S, ForwardError>>
where
    D: Dialer + 'static,
    D::Link: LaneStream<S> + 'static,
    F: Dialer + 'static,
    F::Link: LaneStream<S> + 'static,
{
    let native = match route {
        Route::Native(link) if owner.as_ref().is_some_and(StandbyOwner::has_standby) => Some(link),
        _ => None,
    };
    // Keep direct attempts moving beside a blocked standby stream, too. Only a
    // backed native open can be given up on loss of its original link.
    let mut watching = owner.as_ref().is_some_and(StandbyOwner::has_standby);
    let mut open = std::pin::pin!(async {
        match route {
            Route::Native(link) => link.open(user).await,
            Route::Yggdrasil(link) => link.open(user).await,
        }
    });
    loop {
        tokio::select! {
            biased;
            Some(command) = controls.inbox.recv() => {
                if controls.apply(command, owner, paths) {
                    return None;
                }
            }
            opened = &mut open => {
                return Some(opened).filter(|it| {
                    it.is_ok() || !native.is_some_and(|link| link.fell_silent())
                });
            }
            moved = follow(owner, paths), if watching => {
                let Some(link) = native else {
                    watching = moved.is_ok();
                    continue;
                };
                match moved {
                    // A preference change can announce another route without losing this link.
                    Ok(_) if owner.as_ref().is_some_and(|live| {
                        live.holds(|held| std::ptr::eq(held, link.as_ref()), |_| false)
                    }) && !link.fell_silent() => {}
                    Ok(_) => return None,
                    // The owner is built again for a link that fell silent.
                    Err(StandbyError::Denied) if link.fell_silent() => return None,
                    // A spent owner has nothing else: the open keeps its own answer, unless it fails
                    // because the link fell silent later; then it is made again.
                    Err(_) => watching = false,
                }
            }
        }
    }
}

/// A new owner with the choices that the program made on the lane.
fn built<D, F>(
    build: &mut impl FnMut() -> StandbyOwner<D, F>,
    controls: &Controls,
) -> StandbyOwner<D, F>
where
    D: Dialer + 'static,
    D::Link: 'static,
    F: Dialer + 'static,
    F::Link: 'static,
{
    let mut live = build();
    live.restore_actions(controls.saved.clone());
    live
}

/// The active route of the lane, building an owner when there is none. An owner kept from an
/// earlier open that turns out to be spent is replaced once, so every open gets a whole dial
/// budget unless its own bound ends first. A typed refusal answers at once and drops the
/// owner: nothing retries it until the next open. `Err(None)` is a closed owner. The native
/// link `left` is no route any more, though the owner may not have seen its end yet.
/// cancel-safe: YES — the progress stays in the owner.
async fn route_of<D, F>(
    owner: &mut Option<StandbyOwner<D, F>>,
    build: &mut impl FnMut() -> StandbyOwner<D, F>,
    refusals: &mut watch::Receiver<Option<NetworkError>>,
    paths: &watch::Sender<Option<StreamPath>>,
    left: Option<&Weak<D::Link>>,
    controls: &mut Controls,
) -> Result<Route<D::Link, F::Link>, Option<ForwardError>>
where
    D: Dialer + 'static,
    D::Link: LaneLink + 'static,
    F: Dialer + 'static,
    F::Link: LaneLink + 'static,
{
    loop {
        let fresh = owner.is_none();
        let live = owner.get_or_insert_with(|| built(build, controls));
        if let Some(route) = live.route()
            && !matches!(&route, Route::Native(a) if left.map(Weak::as_ptr) == Some(Arc::as_ptr(a)))
        {
            return Ok(route);
        }
        let advanced = loop {
            tokio::select! {
                biased;
                Some(command) = controls.inbox.recv() => {
                    if controls.apply(command, owner, paths) {
                        return Err(Some(ForwardError::PeerClosed));
                    }
                }
                Ok(()) = refusals.changed() => break None,
                advanced = follow(owner, paths) => break Some(advanced),
            }
        };
        match advanced {
            Some(Ok(_)) => {}
            Some(Err(spent)) => {
                discard(owner, paths).await;
                let error = owner_error(spent);
                if fresh || error.is_none() {
                    return Err(error);
                }
            }
            None => {
                let refused = *refusals.borrow_and_update();
                // The standby goes on, and with it the open.
                if !ends_owner(refused, owner) {
                    continue;
                }
                discard(owner, paths).await;
                return Err(refused.map(forward_error));
            }
        }
    }
}

/// Maps the native dial's typed failure to the tracked-open forwarding error: a denial stays a
/// denial, a deadline a deadline, a full pool a stream-capacity refusal, and every other failure
/// (a key mismatch included: the address does not lead to the expected peer) is unavailable.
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
#[cfg(test)]
mod watch_cases;
