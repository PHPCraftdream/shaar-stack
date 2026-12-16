//! The birthday trial on the Client side (leaf BDAY-1b, slice 4a-3). After the honest punch rounds
//! have failed, a hard Client offers the trial to the Server over its punch link and, on an Answer,
//! hands its side to a detached task; the dial goes on at once and its result is not touched. One
//! Offer per peer per 600 s, so the exchange costs the dial its window (3 s) at most once in ten
//! minutes, and the trial of 20 s never overlaps another.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::pin::Pin;
use std::time::Duration;

use iroh_base::PublicKey;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::network::observe::SinkContext;
use crate::startup::facade::WorkLane;

use crate::network::signaling::punch::{EndReason, PunchLink};
use crate::network::signaling::spray::{
    self, Admit, Agreement, Cooldown, DEFAULT_PROBES, DEFAULT_SOCKETS, MIN_EXCHANGE, OverPunch,
    Rng, Role, Side, UdpOpener,
};
use crate::network::{Handover, HitDirection, HitSink, Session};
use crate::startup::resources::SharedResources;

/// What the dial needs from the world, so the cases can stand in for it.
pub(in crate::startup::role) trait Ground: Send + 'static {
    /// The role this device plays now; `None` while the host observation has not classified it.
    fn role(&self) -> Option<Role>;

    /// The public IPv4 address of this device, from the host's DHT observation.
    fn public_ip(&self) -> Option<Ipv4Addr>;

    /// The hard side of an agreement, to its end.
    fn run(&self, agreement: Agreement) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

    /// A spray socket, for the easy side (leaf BDAY-1b-4b, slice 4b-2).
    type Port: Send + 'static;

    /// A fresh spray socket and the external endpoint it has; `None` when that cannot be learned.
    fn open(&mut self) -> impl Future<Output = Option<(Self::Port, SocketAddrV4)>> + Send;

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
        spray::local_role()
    }

    async fn open(&mut self) -> Option<(UdpSocket, SocketAddrV4)> {
        spray::open_socket(&self.nodes).await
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
        match self.resources.punch_address()? {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        }
    }

    fn run(&self, agreement: Agreement) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        let sink = self.sink.clone();
        Box::pin(async move {
            // The sender stays alive for the whole run: dropping it would cancel the trial.
            let (_keep, cancel) = watch::channel(false);
            let done = spray::run_hard_agreed(&mut UdpOpener, &agreement, cancel).await;
            crate::network::observe::emit(done.line(Role::Hard));
            // The socket that heard the easy side holds the mapping that the hit created.
            if let (Some((sink, key)), Some(hit)) = (sink, done.found) {
                sink.deliver(hit.port, hit.peer, HitDirection::Dial(key))
                    .await;
            }
        })
    }
}

/// How long after an Offer that nobody answered the next may go out (leaf BDAY-5c): a Server that
/// does not know its role yet drops the Offer without a word, and it learns the role within a few
/// walks of its own.
const RETRY_GAP: Duration = Duration::from_secs(15);
/// Offers in a row that nobody answered, after which the pause of ten minutes holds as before.
const MAX_SILENT: u8 = 4;

/// The dial's state for the trial: the cooldown per peer, the mailbox on which the session of a hit
/// reaches the next dial, the reason of the last skipped Offer that was already printed, and the
/// Offers in a row that nobody answered with the time before which the next must not go out.
pub(in crate::startup::role) struct SprayDial<G: Ground> {
    ground: G,
    cooldown: Cooldown,
    mailbox: Option<tokio::sync::mpsc::Receiver<Session>>,
    /// A session that [`Self::ready`] took off the mailbox and the next dial has not taken yet.
    held: Option<Session>,
    noted: Option<&'static str>,
    silent: u8,
    retry_at: Option<Instant>,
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
    /// Gives the dial the handover of a hit: the sink goes into the ground with the key of the
    /// Server to dial, the receiver becomes the mailbox that [`Self::take_session`] reads.
    pub(in crate::startup::role) fn set_handover(&mut self, handover: Handover, peer: PublicKey) {
        let (sink, mailbox) = HitSink::channel(handover);
        self.ground.sink = Some((sink, peer));
        self.mailbox = Some(mailbox);
    }
}

impl<G: Ground> SprayDial<G> {
    pub(in crate::startup::role) fn new(ground: G) -> Self {
        Self {
            ground,
            cooldown: Cooldown::new(),
            mailbox: None,
            held: None,
            noted: None,
            silent: 0,
            retry_at: None,
        }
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
            self.ground.role(),
        ))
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

    /// The session of a hit that is still open, taken from the mailbox (leaf BDAY-2c-3). A session
    /// that closed while it waited is dropped; at most one is held, and none is a normal answer.
    pub(in crate::startup::role) fn take_session(&mut self) -> Option<Session> {
        if let Some(session) = self.held.take().filter(Session::is_open) {
            return Some(session);
        }
        let mailbox = self.mailbox.as_mut()?;
        while let Ok(session) = mailbox.try_recv() {
            if session.is_open() {
                return Some(session);
            }
        }
        None
    }

    /// Resolves once a session of a hit waits for the next dial (leaf BDAY-6b); it is kept in the
    /// dial for [`Self::take_session`]. Never resolves without a mailbox or after it closed.
    /// cancel-safe: yes — a received session is stored in the same poll, nothing is awaited between.
    pub(in crate::startup::role) async fn ready(&mut self) {
        if self.held.as_ref().is_some_and(Session::is_open) {
            return;
        }
        let Some(mailbox) = self.mailbox.as_mut() else {
            return std::future::pending().await;
        };
        loop {
            match mailbox.recv().await {
                Some(session) if session.is_open() => {
                    self.held = Some(session);
                    return;
                }
                Some(_) => {}
                None => return std::future::pending().await,
            }
        }
    }

    /// Offers the trial over `link` and starts this side when it is answered. `reason` is why the
    /// honest punch round that just failed ended: the Offer goes out only after `Probe`, the round
    /// in which an Answer came back, so the control link carries both ways (leaf BDAY-1c); after
    /// any other reason nothing is sent, nothing is waited for and nothing is booked. It also goes
    /// out only when at least [`MIN_EXCHANGE`] is left to `deadline`: the Server starts its trial on
    /// the first copy of the Offer, and the dial is cut at `deadline`, so an Offer sent into less
    /// would leave the Server spraying alone and the cooldown booked (leaf BDAY-5a); nothing is
    /// sent or booked then, and the next round tries again. `false` when no trial started: that
    /// reason, the role is not hard or unknown, no public address is known, too little time is
    /// left, an Offer that nobody answered is less than [`RETRY_GAP`] old, the peer had an Offer
    /// lately, the peer did not answer inside the window or `deadline`, or its Answer does not fit.
    /// The cooldown is booked with the Offer; when nobody answers it is forgotten, so the next
    /// Offer may follow after [`RETRY_GAP`] (the Server may not have known its role yet), and only
    /// the [`MAX_SILENT`]th silent Offer in a row keeps it for ten minutes, so a silent peer costs
    /// the dial its window four times and then once in ten minutes, not at every dial (leaf
    /// BDAY-5c). One operator line says how a round that could have offered ended.
    pub(in crate::startup::role) async fn attempt<L: PunchLink + Send>(
        &mut self,
        link: &mut L,
        peer: [u8; 32],
        epoch: u32,
        deadline: Instant,
        reason: EndReason,
    ) -> bool {
        if reason != EndReason::Probe {
            return false;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        let Some(role) = self.ground.role() else {
            self.skip("role", left);
            return false;
        };
        let ip = match (role, self.ground.public_ip()) {
            (Role::Hard, None) => {
                self.skip("address", left);
                return false;
            }
            (_, ip) => ip,
        };
        if left < MIN_EXCHANGE {
            self.skip("time", left);
            return false;
        }
        if self.retry_at.is_some_and(|at| Instant::now() < at) {
            self.skip("retry", left);
            return false;
        }
        // An easy side opens a socket and pings for its endpoint first, so a peer that would refuse
        // the Offer anyway is checked before that costs anything.
        let mut port = None;
        if role == Role::Easy {
            if self.cooldown.check(peer, epoch, Instant::now()) != Admit::Fresh {
                return false;
            }
            let Some((socket, endpoint)) = self.ground.open().await else {
                self.skip("endpoint", left);
                return false;
            };
            if deadline.saturating_duration_since(Instant::now()) < MIN_EXCHANGE {
                self.skip("time", left);
                return false;
            }
            port = Some((socket, endpoint));
        }
        if self.cooldown.admit(peer, epoch, Instant::now()) != Admit::Fresh {
            return false;
        }
        let (side, port) = match (port, ip) {
            (Some((socket, endpoint)), _) => (
                Side {
                    role: Role::Easy,
                    address: endpoint,
                    planned: DEFAULT_PROBES,
                },
                Some(socket),
            ),
            (None, Some(ip)) => (
                Side {
                    role: Role::Hard,
                    address: SocketAddrV4::new(ip, 0),
                    planned: DEFAULT_SOCKETS,
                },
                None,
            ),
            (None, None) => return false,
        };
        let token = Rng::from_os().token();
        let began = Instant::now();
        let agreement = spray::initiate(&mut OverPunch(link), side, epoch, token, deadline).await;
        self.noted = None;
        let outcome = if agreement.is_some() {
            "answered"
        } else {
            "no-answer"
        };
        crate::network::observe::emit(offer_line(outcome, left, began.elapsed(), Some(role)));
        let Some(agreement) = agreement else {
            self.silent += 1;
            if self.silent < MAX_SILENT {
                // Nobody answered, so no trial started and none is held against the peer: the next
                // Offer may go out after the gap.
                self.cooldown.forget(peer);
                self.retry_at = Some(Instant::now() + RETRY_GAP);
            } else {
                self.silent = 0;
                self.retry_at = None;
            }
            return false;
        };
        self.silent = 0;
        self.retry_at = None;
        // SDK-owned detached trial task: the sink context is captured so its
        // hit-delivery line routes to this role; the dial never joins the trial
        // and the client's joined close aborts the composition that ends it.
        let context = SinkContext::capture();
        match port {
            Some(port) => tokio::spawn(
                context
                    .clone()
                    .wrap_gated(self.ground.run_easy(agreement, port), WorkLane::Worker),
            ),
            None => tokio::spawn(context.wrap_gated(self.ground.run(agreement), WorkLane::Worker)),
        };
        true
    }

    /// Prints the line of a skipped Offer unless its reason was already printed.
    fn skip(&mut self, reason: &'static str, left: Duration) {
        if let Some(line) = self.note_skip(reason, left) {
            crate::network::observe::emit(line);
        }
    }
}
