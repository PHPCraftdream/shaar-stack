//! The birthday trial on the Server side (leaf BDAY-1b, slice 4a-2). The punch responder hands every
//! datagram of its link to [`Spray`] first: a message of the trial is handled here, anything else is
//! left to the punch code as before. When this device is the easy side, an Offer of the allowlisted
//! peer is answered with the endpoint of a fresh spray socket (learned from DHT pings) and the
//! easy side of the trial runs in a task the responder owns; it is aborted with the responder, so
//! nothing outlives the composition. When this device is the hard side (leaf BDAY-1b-4b, slice
//! 4b-1), an easy Offer is answered with the public address of the device (port zero) and the hard
//! side runs in the same way, a hit being dialed back to the peer. One trial per peer at a time
//! and one per 600 s; a hard side also needs the program's [`HardGate`](spray::HardGate).

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use iroh_base::PublicKey;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::network::observe::SinkContext;
use crate::network::signaling::spray::{
    self, Agreement, Cooldown, DEFAULT_SOCKETS, HardRight, Kind, Rng, Role, Side, UdpOpener,
};
use crate::network::{HitDirection, HitSink};
use crate::network::{
    observe,
    signaling::punch::{EXCHANGE_BUDGET, PunchLink},
};
use crate::startup::facade::WorkLane;
use crate::startup::resources::SharedResources;
use crate::startup::role::server_close::TrialBook;

/// What the responder needs from the world, so the cases can stand in for it.
pub(super) trait Ground: Send + 'static {
    /// A spray socket.
    type Port: Send + 'static;

    /// The role this device plays now; `None` while host observation has not classified it.
    fn role(&self) -> Option<Role>;

    /// A fresh spray socket and the external endpoint it has; `None` when that cannot be learned.
    fn open(&mut self) -> impl Future<Output = Option<(Self::Port, SocketAddrV4)>> + Send;

    /// The easy side of an agreement, to its end, on the socket `open` gave.
    fn run(
        &self,
        agreement: Agreement,
        port: Self::Port,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

    /// The public IPv4 address of this device, from the host's DHT observation (leaf BDAY-1b-4b).
    fn public_ip(&self) -> Option<Ipv4Addr>;

    /// Whether the peer may still be served: a peer refused while the endpoint was
    /// being learned gets no Answer, and nothing is booked for it.
    fn admitted(&self) -> bool {
        true
    }

    /// Why an Offer of `peer` is not to be answered because of this device's own trials
    /// toward it; with `book` an admitted one is entered as this pair's trial.
    fn contest(&self, _peer: [u8; 32], _book: bool) -> Option<&'static str> {
        None
    }

    /// The right to run a hard side for an Offer of `peer`; `None` while another trial holds it.
    fn answer_right(&self, peer: [u8; 32]) -> Option<HardRight>;

    /// The hard side of an agreement with `peer`, to its end; a hit is dialed back to the peer.
    fn run_hard(
        &self,
        agreement: Agreement,
        peer: [u8; 32],
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>>;
}

/// The real world uses the process-global host observation for role classification and this Server
/// identity's configured bootstrap hosts for spray endpoint discovery. With a sink, a hit is handed
/// over into a session for the accept loop (leaf BDAY-2c-2); without one it ends at the line.
pub(super) struct Real {
    pub(super) sink: Option<HitSink>,
    pub(super) resources: SharedResources,
    /// Configured bootstrap hosts for this Server identity's spray endpoint discovery.
    pub(super) nodes: spray::KnownNodes,
    /// The authenticated signaling key of the one peer this responder serves: the easy side's
    /// accept is bound to it, so a hit cannot hand over another allowlisted identity.
    pub(super) peer: PublicKey,
    /// The composition's trial book and own key; `None` where no lane can offer.
    pub(super) pairs: Option<(TrialBook, [u8; 32])>,
}

impl Ground for Real {
    type Port = UdpSocket;

    fn role(&self) -> Option<Role> {
        self.resources.nat_role()
    }

    async fn open(&mut self) -> Option<(UdpSocket, SocketAddrV4)> {
        #[cfg(test)]
        if let Some(world) = self.resources.trial_world() {
            return world.open();
        }
        spray::open_socket(&self.nodes).await
    }

    fn run(
        &self,
        agreement: Agreement,
        mut port: UdpSocket,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        let sink = self.sink.clone();
        // The peer of the channel this responder was built for: the accept only admits it.
        let expected = self.peer;
        #[cfg(test)]
        let world = self.resources.trial_world().cloned();
        Box::pin(async move {
            #[cfg(not(test))]
            let found = easy_hit(&mut port, &agreement).await;
            #[cfg(test)]
            let found = match &world {
                Some(world) => Some(world.heard().await),
                None => easy_hit(&mut port, &agreement).await,
            };
            // The endpoint heard is the hard side's, and the spray socket is the one it heard us on.
            if let Some(sink) = sink
                && let Some(peer) = found
            {
                sink.deliver(port, peer, HitDirection::AcceptExpected(expected))
                    .await;
            }
        })
    }

    fn contest(&self, peer: [u8; 32], book: bool) -> Option<&'static str> {
        let (pairs, own) = self.pairs.as_ref()?;
        pairs.may_answer(*own, peer, book, Instant::now())
    }

    fn public_ip(&self) -> Option<Ipv4Addr> {
        match self.resources.punch_address()? {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        }
    }

    fn answer_right(&self, peer: [u8; 32]) -> Option<HardRight> {
        self.resources.answer_right(peer)
    }

    fn run_hard(
        &self,
        agreement: Agreement,
        peer: [u8; 32],
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        let sink = self.sink.clone();
        Box::pin(async move {
            // The task is aborted to cancel; the sender stays alive for the whole run.
            let (_keep, cancel) = watch::channel(false);
            let done = spray::run_hard_agreed(&mut UdpOpener, &agreement, cancel).await;
            observe::emit(done.line(Role::Hard));
            // The socket that heard the easy side holds the mapping that the hit created; this
            // side dials the peer over it.
            if let (Some(sink), Some(hit), Ok(key)) =
                (sink, done.found, PublicKey::from_bytes(&peer))
            {
                sink.deliver(hit.port, hit.peer, HitDirection::Dial(key))
                    .await;
            }
        })
    }
}

/// The easy side's run, to the endpoint it heard if it has a hit.
async fn easy_hit(port: &mut UdpSocket, agreement: &Agreement) -> Option<SocketAddrV4> {
    // The task is aborted to cancel; the sender stays alive for the whole run.
    let (_keep, cancel) = watch::channel(false);
    let done = spray::run_easy_agreed(port, agreement, &mut Rng::from_os(), cancel).await;
    observe::emit(done.line(Role::Easy));
    done.found
}

/// What a responder remembers of its peer: the cooldown of the trial and the
/// pace of its probe bursts. Clones share it, so a key that is linked again keeps
/// it. The lock is never held across an await.
#[derive(Clone, Default)]
pub(super) struct Memory(Arc<Mutex<Remembered>>);

#[derive(Default)]
pub(super) struct Remembered {
    pub(super) cooldown: Cooldown,
    pub(super) pace: Pace,
}

/// The burst and walk state of one peer.
#[derive(Default)]
pub(super) struct Pace {
    /// The epoch of the last Offer that was considered for a burst.
    pub(super) last_epoch: Option<u32>,
    pub(super) last_batch: Option<Instant>,
    /// The last burst to private addresses alone.
    pub(super) last_private: Option<Instant>,
    pub(super) walks: u32,
    pub(super) last_walk: Option<Instant>,
}

impl Memory {
    pub(super) fn lock(&self) -> MutexGuard<'_, Remembered> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The responder's state for the trial of one peer.
pub(super) struct Spray<G: Ground> {
    ground: G,
    memory: Memory,
    trials: JoinSet<()>,
    /// The Answer of the last Offer, for a copy of it that arrives later.
    answered: Option<(u32, Vec<u8>)>,
    /// Why the last Offer was dropped, once printed: the copies of one Offer print one line.
    dropped: Option<&'static str>,
    /// The lines printed, for the cases.
    #[cfg(test)]
    pub(super) said: Vec<String>,
}

impl<G: Ground> Spray<G> {
    /// A responder that knows nothing of its peer yet.
    #[cfg(test)]
    pub(super) fn new(ground: G) -> Self {
        Self::recalling(ground, Memory::default())
    }

    /// A responder that goes on from what `memory` holds of its peer.
    pub(super) fn recalling(ground: G, memory: Memory) -> Self {
        Self {
            ground,
            memory,
            trials: JoinSet::new(),
            answered: None,
            dropped: None,
            #[cfg(test)]
            said: Vec::new(),
        }
    }

    /// The memory of this responder's peer, which its bursts share.
    pub(super) fn memory(&self) -> Memory {
        self.memory.clone()
    }

    /// Prints the line of an Offer that this device did not answer (leaf BDAY-5c), once until the
    /// reason changes or an Offer is answered: a device that cannot answer would otherwise stay
    /// silent, and the Client could not tell it from a lost datagram.
    fn drop_offer(&mut self, reason: &'static str) {
        if self.dropped == Some(reason) {
            return;
        }
        self.dropped = Some(reason);
        let role = spray::role_word(self.ground.role());
        self.say(format!(
            "shaar: spray offer-in outcome=dropped:{reason} role={role}"
        ));
    }

    fn say(&mut self, line: String) {
        #[cfg(test)]
        self.said.push(line.clone());
        observe::emit(line);
    }

    /// Trials running now.
    #[cfg(test)]
    pub(super) fn running(&mut self) -> usize {
        while self.trials.try_join_next().is_some() {}
        self.trials.len()
    }

    /// Handles one datagram of the link. `false` when it is no message of the trial, so the punch
    /// code reads it; `true` when it was one, whether it was answered or not.
    pub(super) async fn handle<L: PunchLink>(
        &mut self,
        raw: &[u8],
        peer: [u8; 32],
        link: &mut L,
    ) -> bool {
        let Some(message) = spray::decode(raw) else {
            return false;
        };
        if message.kind != Kind::Offer {
            return true;
        }
        // The easy side answers a hard Offer with its endpoint; the hard side answers an easy one
        // with its address (slice 4b-1); two sides of one kind need no trial.
        match self.ground.role() {
            Some(Role::Easy) => {}
            Some(Role::Hard) => {
                if message.role == Role::Hard {
                    self.drop_offer("role-hard");
                    return true;
                }
                return self.handle_as_hard(raw, peer, link).await;
            }
            None => {
                self.drop_offer("role-unknown");
                return true;
            }
        }
        let now = Instant::now();
        let admitted = spray::prepare(raw, Role::Easy, peer, &self.memory.lock().cooldown, now);
        let Some(admitted) = admitted else {
            self.drop_offer("cooldown");
            return true;
        };
        if !admitted.fresh {
            // A copy of an Offer already answered: the same Answer again, and nothing else.
            if let Some((epoch, bytes)) = &self.answered
                && *epoch == admitted.offer.epoch
            {
                let _ = link.send_raw(bytes, EXCHANGE_BUDGET).await;
            }
            return true;
        }
        while self.trials.try_join_next().is_some() {}
        if !self.trials.is_empty() {
            self.drop_offer("busy");
            return true;
        }
        // Asked before the socket costs a ping, and again as the Answer goes out.
        if let Some(reason) = self.ground.contest(peer, false) {
            self.drop_offer(reason);
            return true;
        }
        let Some((port, endpoint)) = self.ground.open().await else {
            self.drop_offer("endpoint");
            return true;
        };
        // Refused during that wait: no cooldown, no cached Answer, the socket is dropped.
        if !self.ground.admitted() {
            return true;
        }
        if let Some(reason) = self.ground.contest(peer, true) {
            self.drop_offer(reason);
            return true;
        }
        let side = Side {
            role: Role::Easy,
            address: endpoint,
            planned: spray::DEFAULT_PROBES,
        };
        let response = spray::answer(
            &admitted,
            side,
            peer,
            &mut self.memory.lock().cooldown,
            Instant::now(),
        );
        let Some(response) = response else {
            self.drop_offer("cooldown");
            return true;
        };
        let _ = link.send_raw(&response.answer, EXCHANGE_BUDGET).await;
        self.answered = Some((admitted.offer.epoch, response.answer));
        self.dropped = None;
        self.say("shaar: spray offer-in outcome=answered role=easy".to_owned());
        if let Some(agreement) = response.start {
            // SDK-owned trial task: the sink context is captured so its hit-delivery
            // line routes to this role even after a cancel; the responder owns the
            // JoinSet (abort on close) — application spawns are never joined here.
            let context = SinkContext::capture();
            self.trials
                .spawn(context.wrap_gated(self.ground.run(agreement, port), WorkLane::Worker));
        }
        true
    }

    /// The hard side of a Server (leaf BDAY-1b-4b, slice 4b-1): an easy Offer is answered with the
    /// public address of this device, port zero (a hard side cannot tell its port), and the plan of
    /// the hard run, which starts after the Answer. A copy of the Offer gets the same Answer and
    /// starts nothing.
    async fn handle_as_hard<L: PunchLink>(
        &mut self,
        raw: &[u8],
        peer: [u8; 32],
        link: &mut L,
    ) -> bool {
        let admitted = spray::prepare(
            raw,
            Role::Hard,
            peer,
            &self.memory.lock().cooldown,
            Instant::now(),
        );
        let Some(admitted) = admitted else {
            self.drop_offer("cooldown");
            return true;
        };
        if !admitted.fresh {
            if let Some((epoch, bytes)) = &self.answered
                && *epoch == admitted.offer.epoch
            {
                let _ = link.send_raw(bytes, EXCHANGE_BUDGET).await;
            }
            return true;
        }
        while self.trials.try_join_next().is_some() {}
        if !self.trials.is_empty() {
            self.drop_offer("busy");
            return true;
        }
        let Some(ip) = self.ground.public_ip() else {
            self.drop_offer("address");
            return true;
        };
        // Asked without booking first: only a side that the book lets answer may take over the
        // right of its own Offer. A busy drop books nothing, so a later copy can be answered.
        if let Some(reason) = self.ground.contest(peer, false) {
            self.drop_offer(reason);
            return true;
        }
        let Some(right) = self.ground.answer_right(peer) else {
            self.drop_offer("busy");
            return true;
        };
        if let Some(reason) = self.ground.contest(peer, true) {
            self.drop_offer(reason);
            return true;
        }
        let side = Side {
            role: Role::Hard,
            address: SocketAddrV4::new(ip, 0),
            planned: DEFAULT_SOCKETS,
        };
        let response = spray::answer(
            &admitted,
            side,
            peer,
            &mut self.memory.lock().cooldown,
            Instant::now(),
        );
        let Some(response) = response else {
            self.drop_offer("cooldown");
            return true;
        };
        let _ = link.send_raw(&response.answer, EXCHANGE_BUDGET).await;
        self.answered = Some((admitted.offer.epoch, response.answer));
        self.dropped = None;
        self.say("shaar: spray offer-in outcome=answered role=hard".to_owned());
        if let Some(agreement) = response.start {
            // SDK-owned trial task, same context capture and ownership boundary as
            // the easy side above.
            let context = SinkContext::capture();
            let run = self.ground.run_hard(agreement, peer);
            let trial = async move {
                let _right = right;
                run.await;
            };
            self.trials
                .spawn(context.wrap_gated(trial, WorkLane::Worker));
        }
        true
    }
}
