//! The links that an attached lane opens streams on, and the sessions that it keeps for them.

#![forbid(unsafe_code)]

use std::sync::Arc;

use tokio::sync::watch;

use crate::network::{
    ForwardError, ForwardStats, LocalForward, NetworkError, ServiceStream, Session,
};
use crate::path::{Dialer, Route, StandbyOwner};

/// The most sessions of an idle lane: the newest one and the one it superseded, which has lost
/// its paths or is a standby that native replaced, and may still carry streams.
pub(in crate::startup::role) const HELD_SESSIONS: usize = 2;

/// A routed link of the lane.
pub(in crate::startup::role) trait LaneLink {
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
pub(in crate::startup::role) trait LaneStream<S>: LaneLink {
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
pub(in crate::startup::role) fn state_of<N: LaneLink, Y: LaneLink>(
    route: &Route<N, Y>,
) -> (bool, bool) {
    match route {
        Route::Native(link) => (link.is_open(), link.is_denied()),
        Route::Yggdrasil(link) => (link.is_open(), link.is_denied()),
    }
}

/// Whether both routes are the same session.
pub(in crate::startup::role) fn same_session<N, Y>(one: &Route<N, Y>, other: &Route<N, Y>) -> bool {
    match (one, other) {
        (Route::Native(one), Route::Native(other)) => std::sync::Arc::ptr_eq(one, other),
        (Route::Yggdrasil(one), Route::Yggdrasil(other)) => std::sync::Arc::ptr_eq(one, other),
        _ => false,
    }
}

/// Resolves once the link of `route` has ended.
pub(in crate::startup::role) async fn end_of<N: LaneLink, Y: LaneLink>(route: &Route<N, Y>) {
    match route {
        Route::Native(link) => link.ended().await,
        Route::Yggdrasil(link) => link.ended().await,
    }
}

/// One session of the lane's streams.
pub(in crate::startup::role) struct Kept<N, Y> {
    pub(in crate::startup::role) route: Route<N, Y>,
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
pub(in crate::startup::role) struct Held<N, Y>(pub(in crate::startup::role) Vec<Kept<N, Y>>);

impl<N: LaneLink, Y: LaneLink> Held<N, Y> {
    pub(in crate::startup::role) fn holds(&self, route: &Route<N, Y>) -> bool {
        self.0.iter().any(|kept| kept.is(route))
    }

    /// The users of the session of `route`: its own if the lane holds it.
    pub(in crate::startup::role) fn users(&self, route: &Route<N, Y>) -> watch::Sender<()> {
        let kept = self.0.iter().find(|kept| kept.is(route));
        kept.map_or_else(|| watch::channel(()).0, |kept| kept.users.clone())
    }

    /// Frees a place for `route` in a full list that lacks it: an ended session goes first,
    /// else the oldest, whose streams are cut.
    pub(in crate::startup::role) fn make_room(&mut self, route: &Route<N, Y>) {
        if self.0.len() < HELD_SESSIONS || self.holds(route) {
            return;
        }
        let ended = self.0.iter().position(|kept| !state_of(&kept.route).0);
        self.0.remove(ended.unwrap_or(0));
    }

    /// Keeps the session that has just served a stream.
    pub(in crate::startup::role) fn keep(&mut self, route: Route<N, Y>, users: watch::Sender<()>) {
        if !self.holds(&route) {
            self.make_room(&route);
            self.0.push(Kept { route, users });
        }
    }

    /// Drops the sessions that have ended and the unused standby ones, which frees their
    /// admission slots; `true` when the peer ended one of them with its access denial.
    pub(in crate::startup::role) fn release_ended(&mut self) -> bool {
        let mut denied = false;
        self.0.retain(|kept| {
            let (open, refused) = state_of(&kept.route);
            denied |= !open && refused;
            open && !kept.idle()
        });
        denied
    }

    /// Resolves once a kept session is over; never without one. cancel-safe: YES.
    pub(in crate::startup::role) async fn ended(&self) {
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

/// Whether a noted refusal ends the owner. A denial does not while the owner holds an open
/// link: with none left the owner itself ends as denied. A full pool does not while the owner's
/// standby holds a link or dials one: that standby may hold the slot itself.
pub(in crate::startup::role) fn ends_owner<D, F>(
    refusal: Option<NetworkError>,
    owner: &Option<StandbyOwner<D, F>>,
) -> bool
where
    D: Dialer + 'static,
    D::Link: LaneLink + 'static,
    F: Dialer + 'static,
    F::Link: LaneLink + 'static,
{
    let Some(live) = owner else {
        return true;
    };
    match refusal {
        Some(NetworkError::AccessDenied) => !live.holds(LaneLink::is_open, LaneLink::is_open),
        Some(NetworkError::Capacity) => !live.standby_in_use(),
        _ => true,
    }
}

/// Whether the end of a denied session takes the owner with it, as its denial would.
pub(in crate::startup::role) fn denial_ends<D, F>(
    denied: bool,
    owner: &Option<StandbyOwner<D, F>>,
) -> bool
where
    D: Dialer + 'static,
    D::Link: LaneLink + 'static,
    F: Dialer + 'static,
    F::Link: LaneLink + 'static,
{
    denied && ends_owner(Some(NetworkError::AccessDenied), owner)
}

/// Type-erased forwarding handle for the active route lease. Both link types
/// are shared as `Arc`, so forward workers keep running across route
/// switches: a new route never aborts in-flight streams — the "no stale
/// snapshot replaces ongoing policy work" property. `Send + Sync` bounds are
/// required because forward workers are spawned into a capped `JoinSet`.
pub(crate) trait RouteLink: Send + Sync + 'static {
    fn forward(
        &self,
        input: LocalForward,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ForwardStats, ForwardError>> + Send + '_>,
    >;

    /// Whether the peer ended the held session with its access denial: a
    /// synchronous, level-triggered fact read at the shutdown of the role.
    /// The `()` placeholder is never routed, so the default is `false`.
    fn reports_denial(&self) -> bool {
        false
    }
}

impl RouteLink for Session {
    fn forward(
        &self,
        input: LocalForward,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ForwardStats, ForwardError>> + Send + '_>,
    > {
        Box::pin(self.forward_input(input))
    }

    fn reports_denial(&self) -> bool {
        Session::is_denied(self)
    }
}

/// The `Mode::Signal` placeholder link is never routed (standby gate), so
/// this arm is unreachable in practice; it exists only to satisfy the trait.
impl RouteLink for () {
    fn forward(
        &self,
        input: LocalForward,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ForwardStats, ForwardError>> + Send + '_>,
    > {
        // A tracked request must always receive its classified failure.
        if let LocalForward::Tracked { reply, .. } = input {
            let _ = reply.send(Err(ForwardError::PathUnavailable));
        }
        Box::pin(std::future::ready(Err(ForwardError::PathUnavailable)))
    }
}

/// Erases the fallback link type of one active route into a shared handle.
pub(super) fn shared_lease<N, F>(route: Route<N, F>) -> std::sync::Arc<dyn RouteLink>
where
    N: RouteLink,
    F: RouteLink,
{
    match route {
        Route::Native(link) => link as std::sync::Arc<dyn RouteLink>,
        Route::Yggdrasil(link) => link as std::sync::Arc<dyn RouteLink>,
    }
}
