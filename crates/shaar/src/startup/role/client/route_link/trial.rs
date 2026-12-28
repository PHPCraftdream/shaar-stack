//! The birthday trial of an attached lane (leaf PDN-4): what its desk needs to build one,
//! what bounds and stops it, and the tasks and hit mailbox that live as long as the lane's
//! claim, so that they outlast the dialers of its standby owners.

use std::future::{Future, poll_fn};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use iroh_base::PublicKey;
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use tokio::task::JoinSet;

use crate::identity::Identity;
use crate::network::signaling::spray::KnownNodes;
use crate::network::{
    AdmissionGate, AdmissionSlots, Allowlist, Handover, HitDenial, HitSink, Limits, Session,
};
use crate::startup::resources::SharedResources;
use crate::startup::role::client::spray::{Real, SprayDial};
use crate::startup::role::server::ServerParts;
use crate::startup::role::server_close::{Offer, TrialBook};

/// What the live Server lends the trials of its lanes.
pub(in crate::startup) struct TrialKit {
    identity: Identity,
    limits: Limits,
    /// The Server's connection timers.
    settings: crate::ConnectionSettings,
    /// The Server's one pool.
    pool: AdmissionSlots,
    resources: SharedResources,
    nodes: KnownNodes,
    members: Allowlist,
    gate: AdmissionGate,
}

impl TrialKit {
    /// `None` without a live endpoint and control context.
    pub(in crate::startup::role) fn of(
        parts: &ServerParts,
        identity: &Identity,
        members: &Allowlist,
        limits: Limits,
        settings: crate::ConnectionSettings,
    ) -> Option<Self> {
        Some(Self {
            identity: identity.clone(),
            limits,
            settings,
            pool: parts.endpoint.as_ref()?.admission_slots(),
            resources: parts.resources.clone(),
            nodes: parts.nodes.clone(),
            members: members.clone(),
            gate: parts.control.as_ref()?.gate(),
        })
    }

    /// The trial of one lane: a hit reaches the lane's mailbox and no other key passes.
    pub(in crate::startup::role) fn dial(
        &self,
        peer: PublicKey,
        book: TrialBook,
        trials: LaneTrials,
    ) -> SprayDial<Real> {
        let handover = Handover::new(&self.identity, &[peer], self.limits, self.pool.clone())
            .with_settings(self.settings);
        let ground = Real {
            nodes: self.nodes.clone(),
            resources: self.resources.clone(),
            sink: Some((
                HitSink::over(handover, trials.sender()).reporting(trials.denial()),
                peer,
            )),
        };
        let offers = LaneOffers::new(book, self.members.clone(), self.gate.clone(), trials);
        SprayDial::for_lane(ground, offers)
    }
}

/// What bounds the Offers of one lane and ends its trials.
pub(in crate::startup) struct LaneOffers {
    book: TrialBook,
    members: Allowlist,
    gate: AdmissionGate,
    pub(in crate::startup::role) trials: LaneTrials,
}

impl LaneOffers {
    pub(in crate::startup::role) fn new(
        book: TrialBook,
        members: Allowlist,
        gate: AdmissionGate,
        trials: LaneTrials,
    ) -> Self {
        Self {
            book,
            members,
            gate,
            trials,
        }
    }

    /// An Offer to `peer`, only while the Server serves and admits that key.
    pub(in crate::startup::role) fn begin(&self, peer: [u8; 32]) -> Result<Offer, &'static str> {
        if !self.serves(peer) {
            return Err("key");
        }
        self.book.offer(peer, tokio::time::Instant::now())
    }

    /// The right to open a socket ahead of an Offer to `peer`, while [`Self::begin`] would go
    /// through; see [`TrialBook::early_right`].
    pub(in crate::startup::role) fn early_right(
        &self,
        peer: [u8; 32],
    ) -> Option<OwnedSemaphorePermit> {
        if !self.serves(peer) {
            return None;
        }
        self.book.early_right(peer, tokio::time::Instant::now())
    }

    /// Whether the Server serves and admits `peer` now.
    pub(in crate::startup::role) fn serves(&self, peer: [u8; 32]) -> bool {
        self.gate.is_open() && self.members.contains_bytes(&peer)
    }

    /// Whether an Offer to `peer` could be booked now: the Server serves and admits the key,
    /// and the book has the slot for it ([`TrialBook::could_offer`]); nothing is taken, so a
    /// slot this dialer holds itself counts against it.
    pub(in crate::startup::role) fn could_offer(&self, peer: [u8; 32]) -> bool {
        self.serves(peer) && self.book.could_offer(peer, tokio::time::Instant::now())
    }

    /// Resolves once the Server pauses or no longer admits `peer`.
    /// cancel-safe: YES — it only watches.
    pub(in crate::startup::role) fn revoked(
        &self,
        peer: [u8; 32],
    ) -> impl Future<Output = ()> + Send + 'static {
        let (members, gate) = (self.members.clone(), self.gate.clone());
        async move {
            // Subscribed before the first check, so no change is missed.
            let mut keys = members.changes();
            let mut open = gate.changes();
            while gate.is_open() && members.contains_bytes(&peer) {
                let changed = tokio::select! {
                    changed = keys.changed() => changed,
                    changed = open.changed() => changed,
                };
                if changed.is_err() {
                    return;
                }
            }
        }
    }
}

struct Inner {
    sender: mpsc::Sender<Session>,
    mailbox: mpsc::Receiver<Session>,
    tasks: JoinSet<()>,
    denial: HitDenial,
    ended: bool,
}

/// The trial tasks and hit mailbox of one claim; clones share them. The lock is never held
/// across an await.
#[derive(Clone)]
pub(in crate::startup) struct LaneTrials(Arc<Mutex<Inner>>);

impl LaneTrials {
    pub(in crate::startup::role) fn new() -> Self {
        let (sender, mailbox) = mpsc::channel(1);
        Self(Arc::new(Mutex::new(Inner {
            sender,
            mailbox,
            tasks: JoinSet::new(),
            denial: HitDenial::default(),
            ended: false,
        })))
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(in crate::startup::role) fn sender(&self) -> mpsc::Sender<Session> {
        self.inner().sender.clone()
    }

    /// Where a trial of this claim says that the peer denied the key.
    pub(in crate::startup::role) fn denial(&self) -> HitDenial {
        self.inner().denial.clone()
    }

    /// Runs one trial; `false` after [`Self::abort`], which drops it unrun.
    pub(in crate::startup::role) fn spawn(
        &self,
        trial: impl Future<Output = ()> + Send + 'static,
    ) -> bool {
        let mut inner = self.inner();
        while inner.tasks.try_join_next().is_some() {}
        if !inner.ended {
            inner.tasks.spawn(trial);
        }
        !inner.ended
    }

    /// The session of a hit that is still open.
    pub(in crate::startup::role) fn take(&self) -> Option<Session> {
        let mut inner = self.inner();
        while let Ok(session) = inner.mailbox.try_recv() {
            if let Some(session) = inner.denial.usable(session) {
                return Some(session);
            }
        }
        None
    }

    /// The next session of a hit; `None` once ended. cancel-safe: YES — one poll takes it.
    pub(in crate::startup::role) async fn recv(&self) -> Option<Session> {
        poll_fn(|context| self.inner().mailbox.poll_recv(context)).await
    }

    /// Ends the trials and drops what waits in the mailbox.
    pub(in crate::startup) fn abort(&self) {
        let mut inner = self.inner();
        inner.ended = true;
        inner.tasks.abort_all();
        inner.mailbox.close();
        while inner.mailbox.try_recv().is_ok() {}
    }

    /// [`Self::abort`], then joins the tasks.
    /// cancel-safe: YES — a dropped join still aborts them.
    pub(in crate::startup) async fn close(&self) {
        self.abort();
        let mut tasks = std::mem::take(&mut self.inner().tasks);
        tasks.shutdown().await;
    }

    #[cfg(test)]
    pub(in crate::startup::role) fn running(&self) -> usize {
        let mut inner = self.inner();
        while inner.tasks.try_join_next().is_some() {}
        inner.tasks.len()
    }
}
