//! The birthday trial on the Client side (leaf BDAY-1b, slice 4a-3). After the honest punch rounds
//! have failed, a hard Client offers the trial to the Server over its punch link and, on an Answer,
//! hands its side to a task of the dialer; the dial goes on at once and its result is not touched.
//! One Offer per peer per 600 s, so the exchange costs the dial its window (3 s) at most once in
//! ten minutes, and the trial of 20 s never overlaps another. A lane's trial (leaf PDN-4) is the
//! same round under the bounds of its composition ([`LaneOffers`]), with its task and mailbox
//! owned by the lane.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::pin::Pin;
use std::time::Duration;

use iroh_base::PublicKey;
use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::network::signaling::punch::EndReason;
use crate::network::signaling::spray::{
    self, Admit, Agreement, Cooldown, Found, HardRight, MIN_EXCHANGE, Rng, Role, UdpOpener,
};
use crate::network::{Handover, HitDenial, HitDirection, HitSink, Session};
use crate::startup::resources::SharedResources;
use crate::startup::role::client::route_link::LaneOffers;

mod early;
mod offer;

/// How long a round that ended with a probe waits for a discovery whose role is unknown.
const UNKNOWN_ROLE_WAIT: std::time::Duration = std::time::Duration::from_millis(700);
use early::Early;

/// The opening of a spray socket, as a future that runs on its own.
pub(in crate::startup::role) type Opening<P> =
    Pin<Box<dyn Future<Output = Option<(P, Found)>> + Send + 'static>>;

/// What the dial needs from the world, so the cases can stand in for it.
pub(in crate::startup::role) trait Ground: Send + 'static {
    /// The role this device plays now; `None` while the host observation has not classified it.
    fn role(&self) -> Option<Role>;

    /// The public IPv4 address of this device, from the host's DHT observation.
    fn public_ip(&self) -> Option<Ipv4Addr>;

    /// The right to run a hard side for an own Offer to `peer`; `None` while a trial holds it.
    fn offer_right(&self, peer: [u8; 32]) -> Option<HardRight>;

    /// The hard side of an agreement, to its end.
    fn run(&self, agreement: Agreement) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

    /// A spray socket, for the easy side (leaf BDAY-1b-4b, slice 4b-2).
    type Port: Send + 'static;

    /// A fresh spray socket and what its discovery learned; `None` when no endpoint can be
    /// learned.
    fn open(&mut self) -> Opening<Self::Port>;

    /// The easy side of an agreement, to its end, on the socket `open` gave.
    fn run_easy(
        &self,
        agreement: Agreement,
        port: Self::Port,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>>;
}

/// This Client's Mainline bootstrap set discovers its spray endpoint. With a sink and Server key, a
/// birthday-trial hit is handed over into a session for the next dial (leaf BDAY-2c-3).
pub(in crate::startup::role) struct Real {
    /// Mainline bootstrap hosts configured for this Client identity's spray endpoint discovery.
    pub(in crate::startup::role) nodes: spray::KnownNodes,
    pub(in crate::startup::role) resources: SharedResources,
    pub(in crate::startup::role) sink: Option<(HitSink, PublicKey)>,
}

impl Ground for Real {
    type Port = UdpSocket;

    fn role(&self) -> Option<Role> {
        self.resources.nat_role()
    }

    fn open(&mut self) -> Opening<UdpSocket> {
        let nodes = self.nodes.clone();
        // The votes say the role where there are some; only without them do the pings have to.
        let classify = self.resources.nat_role().is_none();
        Box::pin(async move { spray::open_classified(&nodes, classify).await })
    }

    fn run_easy(
        &self,
        agreement: Agreement,
        mut port: UdpSocket,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        let sink = self.sink.as_ref().map(|(sink, _)| sink.clone());
        Box::pin(async move {
            // The sender stays alive for the whole run: dropping it would cancel the trial.
            let (_keep, cancel) = watch::channel(false);
            let done =
                spray::run_easy_agreed(&mut port, &agreement, &mut Rng::from_os(), cancel).await;
            crate::network::observe::emit(done.line(Role::Easy));
            // The endpoint heard is the hard side's; the spray socket is the one it heard us on, and
            // this side accepts the handshake that the hard side dials.
            if let (Some(sink), Some(peer)) = (sink, done.found) {
                sink.deliver(port, peer, HitDirection::Accept).await;
            }
        })
    }

    fn public_ip(&self) -> Option<Ipv4Addr> {
        #[cfg(test)]
        if self.resources.trial_world().is_some() {
            return Some(crate::startup::resources::TrialWorld::PUBLIC_IP);
        }
        match self.resources.punch_address()? {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        }
    }

    fn offer_right(&self, peer: [u8; 32]) -> Option<HardRight> {
        self.resources.offer_right(peer)
    }

    fn run(&self, agreement: Agreement) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        let sink = self.sink.clone();
        #[cfg(test)]
        let world = self.resources.trial_world().cloned();
        Box::pin(async move {
            #[cfg(not(test))]
            let hit = hard_hit(&agreement).await;
            #[cfg(test)]
            let hit = match &world {
                Some(world) => world.hit().await,
                None => hard_hit(&agreement).await,
            };
            // The socket that heard the easy side holds the mapping that the hit created.
            if let (Some((sink, key)), Some((port, peer))) = (sink, hit) {
                sink.deliver(port, peer, HitDirection::Dial(key)).await;
            }
        })
    }
}

/// The hard side's run, to its hit if it has one.
async fn hard_hit(agreement: &Agreement) -> Option<(UdpSocket, SocketAddrV4)> {
    // The sender stays alive for the whole run: dropping it would cancel the trial.
    let (_keep, cancel) = watch::channel(false);
    let done = spray::run_hard_agreed(&mut UdpOpener, agreement, cancel).await;
    crate::network::observe::emit(done.line(Role::Hard));
    done.found.map(|hit| (hit.port, hit.peer))
}

/// How long after an Offer that nobody answered the next may go out (leaf BDAY-5c): a Server that
/// does not know its role yet drops the Offer without a word, and it learns the role within a few
/// walks of its own.
pub(in crate::startup::role) const RETRY_GAP: Duration = Duration::from_secs(15);
/// Offers in a row that nobody answered, after which the pause of ten minutes holds as before.
pub(in crate::startup::role) const MAX_SILENT: u8 = 4;

/// What holds an Offer back.
enum Bounds {
    /// The Client's one dialer: the cooldown per peer, and the Offers in a row that nobody
    /// answered with the time before which the next must not go out.
    Own {
        cooldown: Cooldown,
        silent: u8,
        retry_at: Option<Instant>,
    },
    /// A lane: its composition's book, which outlasts this dialer.
    Lane(LaneOffers),
}

/// The dial's state for the trial: its bounds, the mailbox on which the session of a hit
/// reaches the next dial (a lane's is with its bounds) and the reason of the last skipped Offer
/// that was already printed.
pub(in crate::startup::role) struct SprayDial<G: Ground> {
    ground: G,
    bounds: Bounds,
    mailbox: Option<tokio::sync::mpsc::Receiver<Session>>,
    /// A session that [`Self::ready`] took off the mailbox and the next dial has not taken yet.
    held: Option<Session>,
    /// Epoch of an answered Probe skipped only for time; the next dial offers it (leaf #960).
    pub(in crate::startup::role) defer: Option<u32>,
    /// Where the Client's own trial says that the peer denied it; a lane's is with its bounds.
    denial: HitDenial,
    noted: Option<&'static str>,
    /// The discovery ahead of an Offer and the socket it gave.
    early: Early<G::Port>,
    /// The running trial of a dialer of its own; a lane's is with its bounds.
    own: JoinSet<()>,
}

/// The operator line of one Offer round (leaf BDAY-5a): how it ended, the time the dial had left
/// when it was decided, the time the exchange took (zero when nothing was sent) and the role of
/// this device (leaf BDAY-1b-4b-0).
pub(in crate::startup::role) fn offer_line(
    outcome: &str,
    left: Duration,
    waited: Duration,
    role: Option<Role>,
) -> String {
    format!(
        "shaar: spray offer outcome={outcome} left_ms={} waited_ms={} role={}",
        left.as_millis(),
        waited.as_millis(),
        spray::role_word(role)
    )
}

impl SprayDial<Real> {
    /// The sink that a hit of this dial delivers to, for the cases.
    #[cfg(test)]
    pub(in crate::startup::role) fn hit_sink(&self) -> Option<HitSink> {
        self.ground.sink.as_ref().map(|(sink, _)| sink.clone())
    }

    /// Gives the dial the handover of a hit: the sink goes into the ground with the key of the
    /// Server to dial, the receiver becomes the mailbox that [`Self::take_session`] reads.
    pub(in crate::startup::role) fn set_handover(&mut self, handover: Handover, peer: PublicKey) {
        let (sink, mailbox) = HitSink::channel(handover);
        let sink = sink.reporting(self.denial.clone());
        self.ground.sink = Some((sink, peer));
        self.mailbox = Some(mailbox);
    }
}

impl<G: Ground> SprayDial<G> {
    pub(in crate::startup::role) fn new(ground: G) -> Self {
        let bounds = Bounds::Own {
            cooldown: Cooldown::new(),
            silent: 0,
            retry_at: None,
        };
        Self::bounded(ground, bounds)
    }

    /// The trial of an attached lane, for a new dialer of its claim.
    pub(in crate::startup::role) fn for_lane(ground: G, offers: LaneOffers) -> Self {
        let mut dial = Self::bounded(ground, Bounds::Lane(offers));
        // What a trial reported to an earlier dialer of the claim is not this one's.
        dial.forget_denials();
        dial
    }

    fn bounded(ground: G, bounds: Bounds) -> Self {
        Self {
            ground,
            bounds,
            mailbox: None,
            held: None,
            defer: None,
            denial: HitDenial::default(),
            noted: None,
            early: Early::new(),
            own: JoinSet::new(),
        }
    }

    /// The role of this device: the host's observation, else what the kept discovery showed.
    fn role(&self) -> Option<Role> {
        self.ground.role().or_else(|| self.early.hint())
    }

    /// A dial begins: it gets at most one discovery, and what is kept counts as it.
    pub(in crate::startup::role) fn new_dial(&mut self) {
        self.early.new_dial();
    }

    /// Drops the discovery and its socket, for a link in hand, a lost one or the close.
    pub(in crate::startup::role) fn discard_early(&mut self) {
        self.early.discard();
    }

    /// Aborts and joins the trial of a dialer of its own, a handover of its hit included.
    /// cancel-safe: YES — a dropped join has aborted it already.
    pub(in crate::startup::role) async fn end_trial(&mut self) {
        self.own.shutdown().await;
    }

    /// The line for an Offer that was not sent for `reason`, once until an Offer goes out: a round
    /// that cannot offer comes at every dial and one line says why.
    pub(in crate::startup::role) fn note_skip(
        &mut self,
        reason: &'static str,
        left: Duration,
    ) -> Option<String> {
        if self.noted == Some(reason) {
            return None;
        }
        self.noted = Some(reason);
        Some(offer_line(
            &format!("skipped:{reason}"),
            left,
            Duration::ZERO,
            self.role(),
        ))
    }

    /// Whether a lane's bounds would let an Offer to `peer` go out now; books nothing.
    #[cfg(test)]
    pub(in crate::startup::role) fn admits(&self, peer: [u8; 32]) -> bool {
        matches!(&self.bounds, Bounds::Lane(lane) if lane.begin(peer).is_ok())
    }

    /// The world of the dial, for the cases that change it between rounds.
    #[cfg(test)]
    pub(in crate::startup::role) fn ground_mut(&mut self) -> &mut G {
        &mut self.ground
    }

    /// The mailbox of the dial, for the cases that put a session into it.
    #[cfg(test)]
    pub(in crate::startup::role) fn with_mailbox(
        mut self,
        mailbox: tokio::sync::mpsc::Receiver<Session>,
    ) -> Self {
        self.mailbox = Some(mailbox);
        self
    }

    /// Where a hit of this dial says that the peer denied the key.
    pub(in crate::startup::role) fn denial(&self) -> HitDenial {
        match &self.bounds {
            Bounds::Own { .. } => self.denial.clone(),
            Bounds::Lane(lane) => lane.trials.denial(),
        }
    }

    /// Drops the denials that nobody read, with the ended sessions that wait; an open one is
    /// kept for the next dial; a deferred Offer is dropped (a loss or a new dialer is a reset):
    /// what was reported before says nothing about the next dial.
    pub(in crate::startup::role) fn forget_denials(&mut self) {
        self.held = self.take_session();
        self.defer = None;
        self.denial().take();
    }

    /// The session of a hit that is still open, taken from the mailbox (leaf BDAY-2c-3). A session
    /// that closed while it waited is dropped; at most one is held, and none is a normal answer.
    pub(in crate::startup::role) fn take_session(&mut self) -> Option<Session> {
        let denial = self.denial();
        if let Some(session) = self.held.take().and_then(|held| denial.usable(held)) {
            return Some(session);
        }
        if let Bounds::Lane(lane) = &self.bounds {
            return lane.trials.take();
        }
        let mailbox = self.mailbox.as_mut()?;
        while let Ok(session) = mailbox.try_recv() {
            if let Some(session) = denial.usable(session) {
                return Some(session);
            }
        }
        None
    }

    /// Resolves once a session of a hit waits for the next dial (leaf BDAY-6b), while a denial
    /// of a hit is not taken, or while a deferred Offer (leaf #960) waits: it wakes the owner at
    /// once. cancel-safe: yes — a received session is stored in the same poll, nothing is awaited.
    pub(in crate::startup::role) async fn ready(&mut self) {
        if self.held.as_ref().is_some_and(Session::is_open) || self.defer.is_some() {
            return;
        }
        let denial = self.denial();
        loop {
            let received = async {
                match (&self.bounds, self.mailbox.as_mut()) {
                    (Bounds::Lane(lane), _) => lane.trials.recv().await,
                    (_, Some(mailbox)) => mailbox.recv().await,
                    (_, None) => None,
                }
            };
            let next = tokio::select! {
                biased;
                () = denial.reported() => return,
                next = received => next,
            };
            let Some(session) = next else {
                return denial.reported().await;
            };
            if let Some(session) = denial.usable(session) {
                self.held = Some(session);
                return;
            }
        }
    }

    /// Runs the punch `round` with the discovery of this side's spray socket beside it, unless
    /// this device is known to be hard or no Offer could follow. A round that made a session
    /// drops what was kept; after a round that got an Answer back the discovery is waited for
    /// while an Offer can still follow it, else it goes on for a later round. One discovery per
    /// dial at most. Nothing is booked here.
    /// cancel-safe: NO — as `round`; the discovery stays in the dial.
    pub(in crate::startup::role) async fn beside<T>(
        &mut self,
        peer: [u8; 32],
        epoch: u32,
        deadline: Instant,
        round: impl Future<Output = (Option<T>, EndReason)>,
    ) -> (Option<T>, EndReason) {
        self.early.settle();
        if !self.early.holds()
            && !self.early.spent()
            && let Some(right) = self.early_right(peer, epoch, deadline)
        {
            let opening = self.ground.open();
            self.early.start(opening, right);
            self.early.spend();
        }
        let ended = round.await;
        if ended.0.is_some() {
            self.early.discard();
        } else if ended.1 == EndReason::Probe
            && self.ground.role() != Some(Role::Hard)
            && let Some(until) = deadline.checked_sub(MIN_EXCHANGE)
            && until > Instant::now()
        {
            // An unknown role holds the round only as long as one lost ping costs.
            let until = match self.ground.role() {
                Some(_) => until,
                None => until.min(Instant::now() + UNKNOWN_ROLE_WAIT),
            };
            self.early.wait(until).await;
        }
        ended
    }

    /// `Some` when an easy side's Offer to `peer` could go out as things stand now; a lane's
    /// holds the one early discovery of its composition.
    fn early_right(
        &self,
        peer: [u8; 32],
        epoch: u32,
        deadline: Instant,
    ) -> Option<Option<OwnedSemaphorePermit>> {
        let now = Instant::now();
        if self.role() == Some(Role::Hard) || deadline.saturating_duration_since(now) < MIN_EXCHANGE
        {
            return None;
        }
        match &self.bounds {
            Bounds::Own {
                cooldown, retry_at, ..
            } => {
                let held = retry_at.is_some_and(|at| now < at);
                (!held && cooldown.check(peer, epoch, now) == Admit::Fresh).then_some(None)
            }
            // The Offer's own slot is not taken here: that would turn other lanes away.
            Bounds::Lane(lane) => lane.early_right(peer).map(Some),
        }
    }
}
