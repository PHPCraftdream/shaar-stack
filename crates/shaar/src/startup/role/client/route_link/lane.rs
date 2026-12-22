//! What the native attempts of an attached lane share with its role: the candidate
//! addresses, what they ask of the record lookups, their refusals, and the rest that the
//! refresh walks of one Peer keep between them.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, Semaphore, watch};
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

/// How long one refresh walk may take, and so keep the queue and the turn.
const WALK_BOUND: Duration = Duration::from_secs(10);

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
    /// How many times a request was taken back: by a lookup that took it, or by an answer
    /// that made it needless.
    withdrawals: u32,
}

impl Asked {
    fn withdraw(&mut self) {
        self.lookup = false;
        self.withdrawals = self.withdrawals.wrapping_add(1);
    }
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
            if reached {
                asked.withdraw();
            } else {
                asked.lookup = true;
            }
            let up = std::mem::replace(&mut asked.up, reached.then(Instant::now));
            if !reached && up.is_some_and(|at| at.elapsed() >= STABLE_LINK) {
                asked.lasted = asked.lasted.wrapping_add(1);
            }
        });
    }

    fn withdraw(&self) {
        self.asked.send_modify(Asked::withdraw);
    }

    /// Resolves once a request is taken back after this call. cancel-safe: YES — it only
    /// watches.
    pub(crate) fn withdrawn(&self) -> impl std::future::Future<Output = ()> {
        let mut asks = self.asked.subscribe();
        let before = asks.borrow().withdrawals;
        async move {
            // The sender outlives the wait: it cannot fail.
            let _ = asks.wait_for(|asked| asked.withdrawals != before).await;
        }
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
        // `skipped` marks the request of a lookup that did not run: it stands while nothing
        // has been withdrawn since.
        let (mut since, mut skipped) = (None, None);
        loop {
            let asked = *asks.borrow_and_update();
            if std::mem::replace(&mut lasted, asked.lasted) != asked.lasted {
                wait = Duration::ZERO;
            }
            since = asked.lookup.then(|| since.unwrap_or_else(Instant::now));
            let missing = self.is_missing();
            let retry = skipped == Some(asked.withdrawals);
            let gap = if retry || missing {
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
            let taken = self.asked.borrow().withdrawals;
            let answer = walk().await;
            skipped = answer.is_none().then_some(taken);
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
                    .send_modify(|asked| asked.lookup |= asked.withdrawals == taken),
            }
            last = Instant::now();
        }
    }
}

/// The queue of the refresh walks of the lanes of one Peer, and the rest between them.
#[derive(Default)]
pub(crate) struct Refreshes {
    /// Holds the instant before which no walk starts. Its lock is the queue: it serves the
    /// lanes in the order they asked, so none is shut out, and it is held over the rest and
    /// the walk on purpose. Only refresh walks take it, and dropping one that waits or walks
    /// gives its place up.
    rest_until: Mutex<Option<Instant>>,
}

impl Refreshes {
    /// One refresh walk in the Peer's `turn`, once the walks asked for earlier are done and
    /// the rest is over. `None`, not run, if `withdrawn` resolves while it waits, another
    /// lookup has the turn (it queues behind none), or the resolver is still busy with a
    /// dropped lookup. `walk` is told its deadline and is cut there; a failed or cut one
    /// gives no address.
    /// cancel-safe: NO — a dropped walk is abandoned; its turn is freed and the rest holds.
    pub(crate) async fn walk<F>(
        &self,
        turn: &Semaphore,
        withdrawn: impl std::future::Future<Output = ()>,
        walk: impl FnOnce(Instant) -> F,
    ) -> Option<Vec<SocketAddr>>
    where
        F: std::future::Future<Output = Result<Vec<SocketAddr>, RuntimeError>>,
    {
        let place = async {
            let rest_until = self.rest_until.lock().await;
            if let Some(until) = *rest_until {
                tokio::time::sleep_until(until).await;
            }
            rest_until
        };
        let mut rest_until = tokio::select! {
            biased;
            () = withdrawn => return None,
            guard = place => guard,
        };
        let _turn = turn.try_acquire().ok()?;
        let rested = *rest_until;
        *rest_until = Some(Instant::now() + REFRESH_REST);
        let deadline = Instant::now() + WALK_BOUND;
        let walked = timeout_at(deadline, walk(deadline)).await;
        match walked.unwrap_or(Err(RuntimeError::DeadlineExceeded)) {
            Err(RuntimeError::ResolveBusy) => {
                *rest_until = rested;
                None
            }
            answer => {
                *rest_until = Some(Instant::now() + REFRESH_REST);
                Some(answer.unwrap_or_default())
            }
        }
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
