//! What the native attempts of an attached lane share with its role: the candidate
//! addresses, what they ask of the record lookups, their refusals, and the rest that the
//! refresh walks of one Peer keep between them.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, timeout_at};

use crate::native_discovery::runtime::owner::RuntimeError;
use crate::network::NetworkError;

/// How long a link must have lasted for its loss to start the pause between lookups over.
const STABLE_LINK: Duration = Duration::from_secs(5);

/// How long a request waits before its lookup, one attempt's timeout, so that the attempt
/// that made it can still withdraw it by reaching the peer, as a punch does.
const SETTLE: Duration = Duration::from_secs(3);

/// How long after a refresh walk the Peer starts no other: with a walk of at most 10 s they
/// hold the lookup turn at most a third of the time.
const REFRESH_REST: Duration = Duration::from_secs(20);

/// The candidate addresses of a lane: those of its record lookup, awaited by the first native
/// attempts while it still runs, and then those of the lookups that the lane's attempts ask
/// for. Clones share them.
#[derive(Clone)]
pub(crate) struct LaneAddresses {
    /// `None` while the lane's first lookup runs.
    known: watch::Sender<Option<Arc<[SocketAddr]>>>,
    asked: watch::Sender<Asked>,
}

/// What the native attempts of a lane ask of its lookups.
#[derive(Clone, Copy, Default)]
struct Asked {
    lookup: bool,
    /// When a link was reached that no attempt or loss has ended since.
    up: Option<Instant>,
    /// How many links that had lasted [`STABLE_LINK`] ended.
    lasted: u32,
}

impl From<Vec<SocketAddr>> for LaneAddresses {
    fn from(addresses: Vec<SocketAddr>) -> Self {
        let lane = Self::looking();
        lane.found(addresses);
        lane
    }
}

impl LaneAddresses {
    /// Those of a lane that is built while its record lookup still runs.
    pub(crate) fn looking() -> Self {
        Self {
            known: watch::Sender::new(None),
            asked: watch::Sender::new(Asked::default()),
        }
    }

    /// Takes a lookup's answer, empty for a first one that found none. Addresses withdraw
    /// a request made before them.
    pub(crate) fn found(&self, addresses: Vec<SocketAddr>) {
        if !addresses.is_empty() {
            self.withdraw();
        }
        self.known.send_replace(Some(addresses.into()));
    }

    /// A native attempt has ended, or a native link was lost: without a link a lookup is
    /// asked for, and a reached one withdraws that.
    fn attempted(&self, reached: bool) {
        self.asked.send_modify(|asked| {
            asked.lookup = !reached;
            let up = std::mem::replace(&mut asked.up, reached.then(Instant::now));
            if !reached && up.is_some_and(|at| at.elapsed() >= STABLE_LINK) {
                asked.lasted = asked.lasted.wrapping_add(1);
            }
        });
    }

    fn withdraw(&self) {
        self.asked.send_modify(|asked| asked.lookup = false);
    }

    /// Whether no address is known, not yet or not at all.
    pub(crate) fn is_missing(&self) -> bool {
        self.known.borrow().as_ref().is_none_or(|a| a.is_empty())
    }

    /// Resolves once the first lookup has answered. cancel-safe: YES — it only watches.
    async fn answered(&self) {
        // The sender lives in `self`: the wait cannot fail.
        let _ = self.known.subscribe().wait_for(Option::is_some).await;
    }

    /// Adds the known addresses to `candidates`, waiting until `budget` for a first lookup
    /// that still runs; with none, asks for another lookup. `false` when the first lookup had
    /// not answered.
    pub(crate) async fn list(&self, candidates: &mut Vec<SocketAddr>, budget: Instant) -> bool {
        let mut answer = self.known.subscribe();
        let _ = timeout_at(budget, answer.wait_for(Option::is_some)).await;
        let known = self.known.borrow();
        match known.as_deref() {
            None | Some([]) => self.attempted(false),
            Some(known) => candidates.extend_from_slice(known),
        }
        known.is_some()
    }

    /// Runs the lookups that attempts ask for, one at a time, for the life of the lane, each
    /// [`SETTLE`] after its request at the earliest. One starts no sooner than `pause` after
    /// the one before; while addresses are known that gap doubles up to `cap`, until a link
    /// that lasted is lost. An answer without addresses drops none. A `walk` that gives
    /// `None` did not run and is asked for again after `pause`.
    /// cancel-safe: YES — a dropped lookup frees what it holds.
    pub(crate) async fn find<F>(&self, pause: Duration, cap: Duration, mut walk: impl FnMut() -> F)
    where
        F: std::future::Future<Output = Option<Vec<SocketAddr>>>,
    {
        let mut asks = self.asked.subscribe();
        let (mut last, mut wait, mut lasted) = (Instant::now(), Duration::ZERO, 0);
        let (mut since, mut skipped) = (None, false);
        loop {
            let asked = *asks.borrow_and_update();
            if std::mem::replace(&mut lasted, asked.lasted) != asked.lasted {
                wait = Duration::ZERO;
            }
            since = asked.lookup.then(|| since.unwrap_or_else(Instant::now));
            let missing = self.is_missing();
            let gap = if skipped || missing {
                pause
            } else {
                wait.max(pause)
            };
            let due = since.map(|since| (last + gap).max(since + SETTLE));
            if due.is_none_or(|due| Instant::now() < due) {
                // The sender lives in `self`: the wait cannot fail.
                tokio::select! {
                    _ = asks.changed() => {}
                    () = tokio::time::sleep_until(due.unwrap_or(last)), if due.is_some() => {}
                }
                continue;
            }
            self.withdraw();
            since = None;
            let answer = walk().await;
            skipped = answer.is_none();
            match answer {
                Some(found) => {
                    // Not `found`: a request made during the walk, as by a loss, stays.
                    if !found.is_empty() {
                        self.known.send_replace(Some(found.into()));
                    }
                    if !missing {
                        wait = (wait * 2).clamp(pause, cap);
                    }
                }
                None => self
                    .asked
                    .send_modify(|asked| asked.lookup = asked.up.is_none()),
            }
            last = Instant::now();
        }
    }
}

/// The rest between the refresh walks of the lanes of one Peer.
#[derive(Default)]
pub(crate) struct Refreshes {
    /// No walk starts before this. Only the holder of the lookup turn touches it, so the
    /// lock is never contended, and it is not held across an await.
    rest_until: Mutex<Option<Instant>>,
}

impl Refreshes {
    /// One refresh walk in the Peer's `turn`. `None`, not run, while another lookup has the
    /// turn (it queues behind none), while the walks rest, or when the resolver is still
    /// busy with a dropped lookup. A failed one gives no address.
    /// cancel-safe: NO — a dropped walk is abandoned; its turn is freed and the rest holds.
    pub(crate) async fn walk<F>(
        &self,
        turn: &Semaphore,
        walk: impl FnOnce() -> F,
    ) -> Option<Vec<SocketAddr>>
    where
        F: std::future::Future<Output = Result<Vec<SocketAddr>, RuntimeError>>,
    {
        let _turn = turn.try_acquire().ok()?;
        let rested = *self.until();
        if rested.is_some_and(|until| Instant::now() < until) {
            return None;
        }
        *self.until() = Some(Instant::now() + REFRESH_REST);
        match walk().await {
            Err(RuntimeError::ResolveBusy) => {
                *self.until() = rested;
                None
            }
            answer => {
                *self.until() = Some(Instant::now() + REFRESH_REST);
                Some(answer.unwrap_or_default())
            }
        }
    }

    fn until(&self) -> std::sync::MutexGuard<'_, Option<Instant>> {
        self.rest_until
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// What the attached role gives its dialer: the addresses of the lane, listed again at every
/// attempt and never looked up here, and where a refusal is told.
pub(crate) struct LaneDial {
    pub(crate) addresses: LaneAddresses,
    pub(crate) refusals: watch::Sender<Option<NetworkError>>,
    /// The peer ended a link of this dialer with its access denial: it dials no more.
    pub(crate) denied: bool,
    /// The last attempt listed its candidates once the lane's lookup had answered, or that
    /// answer has been announced since ([`Self::record_arrived`]).
    pub(crate) informed: bool,
}

impl LaneDial {
    /// Resolves once when the lookup answers after an attempt that listed without it, so that
    /// the owner dials at once (leaf PDN-3). cancel-safe: YES — the mark changes only as this
    /// resolves.
    pub(crate) async fn record_arrived(&mut self) {
        if self.informed {
            return std::future::pending().await;
        }
        self.addresses.answered().await;
        self.informed = true;
    }

    /// Tells the role at once what no later candidate or attempt can help.
    pub(crate) fn tell(&self, error: NetworkError) {
        self.refusals.send_replace(Some(error));
    }

    /// A lost link: one that the peer ended with its access denial stops the dialer, any
    /// other asks for a lookup, since the peer may have moved.
    pub(crate) fn lost(&mut self, denied: bool) {
        if denied {
            self.denied = true;
            self.tell(NetworkError::AccessDenied);
        } else {
            self.addresses.attempted(false);
        }
    }

    /// The refusals of one candidate phase.
    pub(crate) fn phase(&self) -> PhaseRefusals {
        PhaseRefusals {
            refusals: self.refusals.clone(),
            seen: Arc::default(),
            addresses: self.addresses.clone(),
        }
    }
}

/// What the candidates of one attempt have answered so far.
#[derive(Default)]
struct Seen {
    full: AtomicBool,
    denied: AtomicBool,
}

/// The refusals of the candidates of one attempt: a denial and a closed endpoint are told at
/// once, a full pool only after every candidate ended without a session, since one of the
/// others may still connect.
#[derive(Clone)]
pub(crate) struct PhaseRefusals {
    refusals: watch::Sender<Option<NetworkError>>,
    seen: Arc<Seen>,
    addresses: LaneAddresses,
}

impl PhaseRefusals {
    /// The failure of one candidate.
    pub(crate) fn candidate(&self, error: NetworkError) {
        match error {
            NetworkError::AccessDenied | NetworkError::Closed => {
                if error == NetworkError::AccessDenied {
                    self.seen.denied.store(true, Ordering::Release);
                }
                self.refusals.send_replace(Some(error));
            }
            NetworkError::Capacity => self.seen.full.store(true, Ordering::Release),
            _ => {}
        }
    }

    /// The end of a candidate list or of a punch round. A peer that denied has answered at
    /// its address, so nothing is looked up for it.
    pub(crate) fn ended(&self, connected: bool) {
        if self.seen.denied.load(Ordering::Acquire) {
            self.addresses.withdraw();
        } else {
            self.addresses.attempted(connected);
        }
        if !connected && self.seen.full.load(Ordering::Acquire) {
            self.refusals.send_replace(Some(NetworkError::Capacity));
        }
    }
}
