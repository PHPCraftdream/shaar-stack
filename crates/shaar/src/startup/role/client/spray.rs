//! The birthday trial on the Client side (leaf BDAY-1b, slice 4a-3). After the honest punch rounds
//! have failed, a hard Client offers the trial to the Server over its punch link and, on an Answer,
//! hands its side to a detached task; the dial goes on at once and its result is not touched. One
//! Offer per peer per 600 s, so the exchange costs the dial its window (3 s) at most once in ten
//! minutes, and the trial of 20 s never overlaps another.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::pin::Pin;

use iroh_base::PublicKey;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::network::signaling::punch::{EndReason, PunchLink};
use crate::network::signaling::spray::{
    self, Admit, Agreement, Cooldown, DEFAULT_SOCKETS, OverPunch, Rng, Role, Side, UdpOpener,
};
use crate::network::{Handover, HitDirection, HitSink, Session};
use crate::startup::resources::SharedResources;

/// What the dial needs from the world, so the cases can stand in for it.
pub(in crate::startup::role) trait Ground: Send + 'static {
    /// The role this device plays now; `None` while its own walks have not shown it.
    fn role(&self) -> Option<Role>;

    /// The public IPv4 address of this device, from its DHT votes.
    fn public_ip(&self) -> Option<Ipv4Addr>;

    /// The hard side of an agreement, to its end.
    fn run(&self, agreement: Agreement) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>>;
}

/// The real world: the role from the DHT votes, the address from the reflexive hint, the trial
/// over UDP sockets, one operator line at its end. With a sink and the key of the Server, a hit is
/// handed over into a session for the next dial (leaf BDAY-2c-3); without one it ends at the line.
pub(in crate::startup::role) struct Real {
    pub(in crate::startup::role) resources: SharedResources,
    pub(in crate::startup::role) sink: Option<(HitSink, PublicKey)>,
}

impl Ground for Real {
    fn role(&self) -> Option<Role> {
        spray::local_role()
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
            eprintln!("{}", done.line(Role::Hard));
            // The socket that heard the easy side holds the mapping that the hit created.
            if let (Some((sink, key)), Some(hit)) = (sink, done.found) {
                sink.deliver(hit.port, hit.peer, HitDirection::Dial(key))
                    .await;
            }
        })
    }
}

/// The dial's state for the trial: the cooldown per peer, and the mailbox on which the session of
/// a hit reaches the next dial.
pub(in crate::startup::role) struct SprayDial<G: Ground> {
    ground: G,
    cooldown: Cooldown,
    mailbox: Option<tokio::sync::mpsc::Receiver<Session>>,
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
        }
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
        let mailbox = self.mailbox.as_mut()?;
        while let Ok(session) = mailbox.try_recv() {
            if session.is_open() {
                return Some(session);
            }
        }
        None
    }

    /// Offers the trial over `link` and starts this side when it is answered. `reason` is why the
    /// honest punch round that just failed ended: the Offer goes out only after `Probe`, the round
    /// in which an Answer came back, so the control link carries both ways (leaf BDAY-1c); after
    /// any other reason nothing is sent, nothing is waited for and nothing is booked. `false` when
    /// no trial started: that reason, the role is not hard or unknown, no public address is known,
    /// the peer had an Offer lately, the peer did not answer inside the window or `deadline`, or
    /// its Answer does not fit. The cooldown is booked with the Offer, so a silent peer costs the
    /// dial its window once in ten minutes and not at every dial.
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
        if self.ground.role() != Some(Role::Hard) {
            return false;
        }
        let Some(ip) = self.ground.public_ip() else {
            return false;
        };
        if self.cooldown.admit(peer, epoch, Instant::now()) != Admit::Fresh {
            return false;
        }
        let side = Side {
            role: Role::Hard,
            address: SocketAddrV4::new(ip, 0),
            planned: DEFAULT_SOCKETS,
        };
        let token = Rng::from_os().token();
        let Some(agreement) =
            spray::initiate(&mut OverPunch(link), side, epoch, token, deadline).await
        else {
            return false;
        };
        tokio::spawn(self.ground.run(agreement));
        true
    }
}
