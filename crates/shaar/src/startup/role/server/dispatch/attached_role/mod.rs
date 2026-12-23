//! The attached Client role state and loop (MES-1b, PDN-1): the product Client's dial
//! machinery, a `NativeDialer` under a `StandbyOwner`, over the live Server's `NativeDial`
//! from the attach stack, holding ONE attach guard for its whole life. Where the Server
//! runs a punch desk, the role claims the link of its peer on it and punches over that
//! (PDN-2). Where the Server holds a Yggdrasil payload endpoint, the role claims the
//! payload binding of its peer and stands by over it, only while the native path is missing
//! (PDN-3). An open that took a native link which dies under it moves to that standby once the
//! owner routes to it. A lane whose record lookup still runs, or answered none, dials that
//! standby beside its first native attempt. A native attempt that reaches nothing and a lost
//! native link ask for another record lookup (PDN-8); the Peer's lanes queue for these, with a
//! rest between.
//! The lane's path watch is told the path a new stream would take.
//! The role builds no composition, endpoint, Mainline node, mapping keeper, registration of
//! its own or relay reservation. Its birthday trials end with it (PDN-4).

#![forbid(unsafe_code)]

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::Duration;

use iroh_base::EndpointId;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::time::Instant;

use super::attached::{AttachGuard, AttachedStack};
use crate::identity::PeerKey;
use crate::network::{
    ForwardError, NativeDial, NetworkError, ServiceStream, Session, YggClaim, YggDial,
};
use crate::path::{Dialer, Mode, PathKind, PolicyConfig, Route, StandbyError, StandbyOwner};
use crate::startup::facade::StreamPath;
use crate::startup::resources::SharedResources;
use crate::startup::role::OpenReply;
use crate::startup::role::client::route_link::Refreshes;
use crate::startup::role::dialers::{LaneAddresses, LaneDial, LaneYgg, NativeDialer};
use crate::startup::role::server_close::DeskClaim;

/// The total bound of one open while it waits for a route.
const DIAL_BUDGET: Duration = Duration::from_secs(20);

/// The least time between two lookups that a lane makes again, and the most that it grows to
/// while the addresses it knows reach nothing.
const RELOOKUP_PAUSE: Duration = Duration::from_secs(10);
const RELOOKUP_CAP: Duration = Duration::from_secs(120);

/// The most sessions of an idle lane: the newest one and the one it superseded, which has lost
/// its paths or is a standby that native replaced, and may still carry streams.
const HELD_SESSIONS: usize = 2;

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
        stop: impl Future<Output = ()>,
        paths: watch::Sender<Option<StreamPath>>,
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
        } = self;
        let peer = peer.to_iroh();
        let trials = claim.as_ref().map(DeskClaim::trials);
        let (report, refusals) = watch::channel(None);
        let (known, lookups) = (addresses.clone(), resources.clone());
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
            let owner = StandbyOwner::new(native, ygg, mode, PolicyConfig::default())
                .expect("the default path policy is valid")
                .on_demand();
            if early { owner.before_native() } else { owner }
        };
        let finding = known.find(RELOOKUP_PAUSE, RELOOKUP_CAP, || {
            relookup(&turn, &refreshes, &lookups, peer, known.withdrawn())
        });
        tokio::select! {
            () = serve_opens(requests, stop, refusals, build, paths) => {}
            () = finding => {}
        }
        if let Some(trials) = trials {
            trials.close().await;
        }
    }
}

/// One more lookup of the peer's record, as [`Refreshes::walk`] runs it.
/// cancel-safe: NO — a dropped lookup is abandoned; its turn and place are freed.
async fn relookup(
    turn: &Semaphore,
    refreshes: &Refreshes,
    resources: &SharedResources,
    key: EndpointId,
    withdrawn: impl Future<Output = ()>,
) -> Option<Vec<SocketAddr>> {
    let walk = |deadline: Instant| async move {
        let resolved = resources.resolve_until(key, true, deadline).await;
        resolved.map(|answer| answer.addresses().to_vec())
    };
    refreshes.walk(turn, withdrawn, walk).await
}

/// A routed link of the lane.
trait LaneLink {
    fn is_open(&self) -> bool;
    /// Whether the peer ended the link with its access denial.
    fn is_denied(&self) -> bool;
    /// Whether the link ended with nothing said by either side.
    fn fell_silent(&self) -> bool {
        !self.is_open() && !self.is_denied()
    }
    /// Resolves once the link has ended. cancel-safe: YES.
    async fn ended(&self);
}

/// A link that the lane opens streams on.
trait LaneStream<S>: LaneLink {
    /// One stream, which holds `user` for as long as it lives.
    async fn open(&self, user: watch::Receiver<()>) -> Result<S, ForwardError>;
}

impl LaneLink for Session {
    fn is_open(&self) -> bool {
        Session::is_open(self)
    }

    fn is_denied(&self) -> bool {
        Session::is_denied(self)
    }

    fn fell_silent(&self) -> bool {
        Session::fell_silent(self)
    }

    async fn ended(&self) {
        let _ = self.closed().await;
    }
}

impl LaneStream<ServiceStream> for Session {
    async fn open(&self, user: watch::Receiver<()>) -> Result<ServiceStream, ForwardError> {
        let mut stream = self.open_stream().await?;
        stream.tie(user);
        Ok(stream)
    }
}

/// The signal-mode fallback link, never routed.
impl LaneLink for () {
    fn is_open(&self) -> bool {
        false
    }

    fn is_denied(&self) -> bool {
        false
    }

    async fn ended(&self) {
        std::future::pending().await
    }
}

impl<S> LaneStream<S> for () {
    async fn open(&self, _user: watch::Receiver<()>) -> Result<S, ForwardError> {
        Err(ForwardError::PathUnavailable)
    }
}

/// Whether the link of `route` is open and whether the peer denied it.
fn state_of<N: LaneLink, Y: LaneLink>(route: &Route<N, Y>) -> (bool, bool) {
    match route {
        Route::Native(link) => (link.is_open(), link.is_denied()),
        Route::Yggdrasil(link) => (link.is_open(), link.is_denied()),
    }
}

/// Resolves once the link of `route` has ended.
async fn end_of<N: LaneLink, Y: LaneLink>(route: &Route<N, Y>) {
    match route {
        Route::Native(link) => link.ended().await,
        Route::Yggdrasil(link) => link.ended().await,
    }
}

/// One session of the lane's streams.
struct Kept<N, Y> {
    route: Route<N, Y>,
    /// Every stream of the session holds a receiver, a finished and dropped one until the peer
    /// has all of it.
    users: watch::Sender<()>,
}

impl<N: LaneLink, Y: LaneLink> Kept<N, Y> {
    fn is(&self, route: &Route<N, Y>) -> bool {
        match (&self.route, route) {
            (Route::Native(held), Route::Native(link)) => Arc::ptr_eq(held, link),
            (Route::Yggdrasil(held), Route::Yggdrasil(link)) => Arc::ptr_eq(held, link),
            _ => false,
        }
    }

    /// A standby session that no stream uses: the lane lets it go. The owner keeps the one
    /// it stands by.
    fn idle(&self) -> bool {
        matches!(self.route, Route::Yggdrasil(_)) && self.users.receiver_count() == 0
    }

    /// Resolves once the session has ended or, for a standby one, has no stream left.
    /// cancel-safe: YES.
    async fn over(&self) {
        let unused = async {
            match self.route {
                Route::Native(_) => std::future::pending().await,
                Route::Yggdrasil(_) => self.users.closed().await,
            }
        };
        tokio::select! {
            () = end_of(&self.route) => {}
            () = unused => {}
        }
    }
}

/// The sessions of the lane's streams, oldest first. A stream does not hold its session, so
/// the lane does while the session is open, as a forward of the Client holds its lease: the
/// owner gives a link up also when only its paths are gone. A standby session is let go with
/// its last stream.
struct Held<N, Y>(Vec<Kept<N, Y>>);

impl<N: LaneLink, Y: LaneLink> Held<N, Y> {
    fn holds(&self, route: &Route<N, Y>) -> bool {
        self.0.iter().any(|kept| kept.is(route))
    }

    /// The users of the session of `route`: its own if the lane holds it.
    fn users(&self, route: &Route<N, Y>) -> watch::Sender<()> {
        let kept = self.0.iter().find(|kept| kept.is(route));
        kept.map_or_else(|| watch::channel(()).0, |kept| kept.users.clone())
    }

    /// Frees a place for `route` in a full list that lacks it: an ended session goes first,
    /// else the oldest, whose streams are cut.
    fn make_room(&mut self, route: &Route<N, Y>) {
        if self.0.len() < HELD_SESSIONS || self.holds(route) {
            return;
        }
        let ended = self.0.iter().position(|kept| !state_of(&kept.route).0);
        self.0.remove(ended.unwrap_or(0));
    }

    /// Keeps the session that has just served a stream.
    fn keep(&mut self, route: Route<N, Y>, users: watch::Sender<()>) {
        if !self.holds(&route) {
            self.make_room(&route);
            self.0.push(Kept { route, users });
        }
    }

    /// Drops the sessions that have ended and the unused standby ones, which frees their
    /// admission slots; `true` when the peer ended one of them with its access denial.
    fn release_ended(&mut self) -> bool {
        let mut denied = false;
        self.0.retain(|kept| {
            let (open, refused) = state_of(&kept.route);
            denied |= !open && refused;
            open && !kept.idle()
        });
        denied
    }

    /// Resolves once a kept session is over; never without one. cancel-safe: YES.
    async fn ended(&self) {
        match self.0.as_slice() {
            [] => std::future::pending().await,
            [only] => only.over().await,
            [older, newer, ..] => tokio::select! {
                () = older.over() => {}
                () = newer.over() => {}
            },
        }
    }
}

/// Whether a noted refusal ends the owner. A full pool does not while the owner's standby
/// holds a link or dials one: that standby may hold the slot itself.
fn ends_owner<D, F>(refusal: Option<NetworkError>, owner: &Option<StandbyOwner<D, F>>) -> bool
where
    D: Dialer + 'static,
    D::Link: 'static,
    F: Dialer + 'static,
    F::Link: 'static,
{
    let full = matches!(refusal, Some(NetworkError::Capacity));
    !(full && owner.as_ref().is_some_and(StandbyOwner::standby_in_use))
}

/// The answer channel of one open.
type Reply<S> = oneshot::Sender<Result<(S, PathKind), ForwardError>>;

/// Serves the lane's opens in order over one standby owner: built at the first open, polled
/// for the life of the lane, dropped once it is spent or refused and built again by the next
/// open.
/// cancel-safe: NO — an in-flight dial or open is abandoned on drop.
async fn serve_opens<S, D, F>(
    mut requests: mpsc::Receiver<Reply<S>>,
    stop: impl Future<Output = ()>,
    mut refusals: watch::Receiver<Option<NetworkError>>,
    mut build: impl FnMut() -> StandbyOwner<D, F>,
    paths: watch::Sender<Option<StreamPath>>,
) where
    D: Dialer + 'static,
    D::Link: LaneStream<S> + 'static,
    F: Dialer + 'static,
    F::Link: LaneStream<S> + 'static,
{
    let mut stop = std::pin::pin!(stop);
    let mut owner: Option<StandbyOwner<D, F>> = None;
    let mut held: Held<D::Link, F::Link> = Held(Vec::with_capacity(HELD_SESSIONS));
    loop {
        let request = tokio::select! {
            biased;
            () = stop.as_mut() => break,
            request = requests.recv() => request,
            () = idle(&mut owner, &mut held, &mut refusals, &paths) => continue,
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
            answer = open_one(&mut owner, &mut held, &mut build, &mut refusals, &paths) => answer,
        };
        // No answer drops the reply: the caller reads a closed lane.
        if let Some(answer) = answer {
            let _ = reply.send(answer);
        }
    }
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
/// and on a refusal, so a peer that refused is not dialed again until then.
/// cancel-safe: YES — the progress stays in the owner.
async fn idle<D, F>(
    owner: &mut Option<StandbyOwner<D, F>>,
    held: &mut Held<D::Link, F::Link>,
    refusals: &mut watch::Receiver<Option<NetworkError>>,
    paths: &watch::Sender<Option<StreamPath>>,
) where
    D: Dialer + 'static,
    D::Link: LaneLink + 'static,
    F: Dialer + 'static,
    F::Link: LaneLink + 'static,
{
    // Ended sessions leave first. A session the owner dialed since the last stream takes a
    // place too, before it has served anything.
    if held.release_ended() {
        return discard(owner, paths).await;
    }
    if let Some(route) = owner.as_ref().and_then(StandbyOwner::route) {
        held.make_room(&route);
    }
    let spent = tokio::select! {
        biased;
        Ok(()) = refusals.changed() => ends_owner(*refusals.borrow_and_update(), owner),
        () = held.ended() => held.release_ended(),
        advanced = follow(owner, paths) => advanced.is_err(),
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
    let refused = held.release_ended() || noted;
    refusals.mark_unchanged();
    // A session that ended since the last open is dialed anew at once.
    let stale = owner
        .as_ref()
        .and_then(StandbyOwner::route)
        .is_some_and(|route| !state_of(&route).0);
    if refused || stale {
        discard(owner, paths).await;
    }
    let deadline = Instant::now() + DIAL_BUDGET;
    // The native link that the last open of this call was given up on.
    let mut left = None;
    loop {
        let routed = route_of(owner, build, refusals, paths, left.as_ref());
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
        let opening = open_on(&route, users.subscribe(), owner, paths);
        // An open made again is cut at the dial deadline; the first has its own setup bound.
        let opened = match left {
            Some(_) => tokio::time::timeout_at(deadline, opening)
                .await
                .unwrap_or(Some(Err(ForwardError::Deadline))),
            None => opening.await,
        };
        let Some(opened) = opened else {
            // Neither the session given up nor its slot is held over the wait for a route.
            if let Route::Native(link) = &route {
                left = Some(Arc::downgrade(link));
            }
            drop(route);
            let denied = held.release_ended();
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
            // Releases the dead session's admission slot before the answer.
            drop(route);
            held.release_ended();
            discard(owner, paths).await;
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
) -> Option<Result<S, ForwardError>>
where
    D: Dialer + 'static,
    D::Link: LaneStream<S> + 'static,
    F: Dialer + 'static,
    F::Link: LaneStream<S> + 'static,
{
    let link = match route {
        Route::Native(link) => link,
        Route::Yggdrasil(link) => return Some(link.open(user).await),
    };
    let Some(live) = owner.as_mut().filter(|live| live.has_standby()) else {
        return Some(link.open(user).await);
    };
    let mut open = std::pin::pin!(link.open(user));
    tokio::select! {
        biased;
        opened = &mut open => Some(opened).filter(|it| it.is_ok() || !link.fell_silent()),
        moved = live.follow_observing_route(|path| report(paths, path)) => match moved {
            Ok(_) => None,
            // A spent owner has nothing else: the open keeps its own answer.
            Err(_) => Some(open.await),
        },
    }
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
) -> Result<Route<D::Link, F::Link>, Option<ForwardError>>
where
    D: Dialer + 'static,
    D::Link: 'static,
    F: Dialer + 'static,
    F::Link: 'static,
{
    loop {
        let fresh = owner.is_none();
        let live = owner.get_or_insert_with(&mut *build);
        if let Some(route) = live.route()
            && !matches!(&route, Route::Native(a) if left.map(Weak::as_ptr) == Some(Arc::as_ptr(a)))
        {
            return Ok(route);
        }
        let advanced = tokio::select! {
            biased;
            Ok(()) = refusals.changed() => None,
            advanced = live.follow_observing_route(|path| report(paths, path)) => Some(advanced),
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

/// The answer of an open whose owner has no route; `None` is a closed lane.
fn owner_error(spent: StandbyError) -> Option<ForwardError> {
    match spent {
        StandbyError::Exhausted | StandbyError::Unavailable => Some(ForwardError::PathUnavailable),
        StandbyError::Denied => Some(ForwardError::AccessDenied),
        StandbyError::Closed => None,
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
