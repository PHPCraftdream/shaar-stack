//! The birthday trials of one composition's pairs (leaf PDN-4): one dial-side trial at a
//! time, one trial per pair per [`MIN_INTERVAL`] whichever side offered it, and the
//! tie-break by key when both offer at once. It lives with the desk, so it outlasts the
//! lanes. A live entry is never dropped: a full book refuses new Offers.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use crate::network::signaling::spray::MIN_INTERVAL;
use crate::startup::role::client::spray::{MAX_SILENT, RETRY_GAP};

/// The most pairs remembered.
pub(in crate::startup::role) const PAIRS: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Began {
    /// This device offered and was answered.
    Offered,
    /// This device answered the peer's Offer.
    Answered,
}

struct Pair {
    peer: [u8; 32],
    /// An own Offer is outstanding.
    offering: bool,
    trial: Option<(Instant, Began)>,
    /// Offers in a row that nobody answered.
    silent: u8,
    /// No own Offer goes out before this.
    hold: Option<Instant>,
}

impl Pair {
    fn trial(&self, now: Instant) -> Option<Began> {
        self.trial
            .filter(|(at, _)| now.saturating_duration_since(*at) < MIN_INTERVAL)
            .map(|(_, began)| began)
    }

    fn held(&self, now: Instant) -> bool {
        self.hold.is_some_and(|until| now < until)
    }
}

/// Clones share one book. Its lock covers short state only.
#[derive(Clone)]
pub(in crate::startup) struct TrialBook {
    slot: Arc<Semaphore>,
    /// One socket opened ahead of an Offer at a time: lanes that punch together must not all
    /// pay for a discovery that one Offer can use.
    early: Arc<Semaphore>,
    pairs: Arc<Mutex<Vec<Pair>>>,
}

impl Default for TrialBook {
    fn default() -> Self {
        Self {
            slot: Arc::new(Semaphore::new(1)),
            early: Arc::new(Semaphore::new(1)),
            pairs: Arc::default(),
        }
    }
}

/// The entry of `peer`, made if there is room.
fn entry(pairs: &mut Vec<Pair>, peer: [u8; 32], now: Instant) -> Option<&mut Pair> {
    if let Some(at) = pairs.iter().position(|pair| pair.peer == peer) {
        return pairs.get_mut(at);
    }
    if pairs.len() >= PAIRS {
        pairs.retain(|pair| pair.offering || pair.trial(now).is_some() || pair.held(now));
    }
    if pairs.len() >= PAIRS {
        return None;
    }
    pairs.push(Pair {
        peer,
        offering: false,
        trial: None,
        silent: 0,
        hold: None,
    });
    pairs.last_mut()
}

impl TrialBook {
    fn pairs(&self) -> MutexGuard<'_, Vec<Pair>> {
        self.pairs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether [`Self::offer`] would take the slot for `peer` now; nothing is taken or entered,
    /// so a full book is not seen here.
    pub(in crate::startup::role) fn could_offer(&self, peer: [u8; 32], now: Instant) -> bool {
        let pairs = self.pairs();
        let free = |pair: &Pair| !pair.offering && !pair.held(now) && pair.trial(now).is_none();
        self.slot.available_permits() > 0
            && pairs.iter().find(|pair| pair.peer == peer).is_none_or(free)
    }

    /// The right to open a socket ahead of an Offer to `peer`, or `None` when none could go
    /// out or another such open runs. The slot of the Offer is not taken.
    pub(in crate::startup::role) fn early_right(
        &self,
        peer: [u8; 32],
        now: Instant,
    ) -> Option<OwnedSemaphorePermit> {
        if !self.could_offer(peer, now) {
            return None;
        }
        Arc::clone(&self.early).try_acquire_owned().ok()
    }

    /// Takes the composition's one slot for an Offer to `peer`, or says why none goes out.
    pub(in crate::startup::role) fn offer(
        &self,
        peer: [u8; 32],
        now: Instant,
    ) -> Result<Offer, &'static str> {
        let mut pairs = self.pairs();
        let pair = entry(&mut pairs, peer, now).ok_or("full")?;
        if pair.trial(now).is_some() {
            return Err("cooldown");
        }
        if pair.held(now) {
            return Err("retry");
        }
        if pair.offering {
            return Err("slot");
        }
        let slot = Arc::clone(&self.slot);
        let slot = slot.try_acquire_owned().map_err(|_| "slot")?;
        pair.offering = true;
        Ok(Offer {
            book: self.clone(),
            peer,
            slot: Some(slot),
        })
    }

    /// Why an Offer of `peer` to the device of key `own` is not answered: while the own
    /// Offer is outstanding the lower key keeps its own, and a pair whose own Offer was
    /// answered has had its trial. With `book` an admitted Offer is entered.
    pub(in crate::startup::role) fn may_answer(
        &self,
        own: [u8; 32],
        peer: [u8; 32],
        book: bool,
        now: Instant,
    ) -> Option<&'static str> {
        let mut pairs = self.pairs();
        if let Some(pair) = pairs.iter().find(|pair| pair.peer == peer) {
            if pair.offering && own < peer {
                return Some("glare");
            }
            if pair.trial(now) == Some(Began::Offered) {
                return Some("cooldown");
            }
        }
        // A full book leaves the answer as it was without one.
        if book && let Some(pair) = entry(&mut pairs, peer, now) {
            pair.trial = Some((now, Began::Answered));
        }
        None
    }

    #[cfg(test)]
    pub(in crate::startup::role) fn is_free(&self) -> bool {
        self.slot.available_permits() == 1
    }
}

/// One outstanding Offer: it holds the slot until it is dropped or its trial takes it.
pub(in crate::startup) struct Offer {
    book: TrialBook,
    peer: [u8; 32],
    slot: Option<OwnedSemaphorePermit>,
}

impl Offer {
    /// Books the pair's trial; the returned slot is held for as long as the trial runs.
    /// `None` when the pair has had its trial while this Offer was out: none may start. That
    /// happens to the higher key, which answers while its own Offer is out; the lower key never
    /// does. A half already running may have sent its probes, so it is kept and no second trial
    /// follows, also when its Answer was lost and nobody runs against it.
    pub(in crate::startup::role) fn answered(mut self) -> Option<OwnedSemaphorePermit> {
        let now = Instant::now();
        {
            let mut pairs = self.book.pairs();
            let pair = entry(&mut pairs, self.peer, now)?;
            if pair.trial(now).is_some() {
                return None;
            }
            pair.trial = Some((now, Began::Offered));
            pair.silent = 0;
            pair.hold = None;
        }
        self.slot.take()
    }

    /// Nobody answered: the next Offer follows after [`RETRY_GAP`], and after the
    /// [`MAX_SILENT`]th in a row only after [`MIN_INTERVAL`]. A pair that answered the
    /// peer meanwhile has yielded, which is no silence.
    pub(in crate::startup::role) fn unanswered(self) {
        let now = Instant::now();
        let mut pairs = self.book.pairs();
        let Some(pair) = entry(&mut pairs, self.peer, now) else {
            return;
        };
        if pair.trial(now).is_some() {
            return;
        }
        pair.silent += 1;
        if pair.silent < MAX_SILENT {
            pair.hold = Some(now + RETRY_GAP);
        } else {
            pair.silent = 0;
            pair.hold = Some(now + MIN_INTERVAL);
        }
    }
}

impl Drop for Offer {
    fn drop(&mut self) {
        let mut pairs = self.book.pairs();
        if let Some(pair) = pairs.iter_mut().find(|pair| pair.peer == self.peer) {
            pair.offering = false;
        }
    }
}
