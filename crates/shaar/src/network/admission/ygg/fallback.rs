#[cfg(test)]
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures::stream::{FuturesUnordered, StreamExt};
use iroh::TransportAddr;
use iroh::endpoint::Connection;
use iroh_base::{CustomAddr, PublicKey};
#[cfg(test)]
use shaar_ygg::YggPump;
use shaar_ygg::{YggBridge, YggCarrier};
use tokio::sync::{Notify, watch};
#[cfg(test)]
use tokio::time::timeout_at;
use tokio::time::{Instant, sleep, sleep_until};

use super::{HANDSHAKE_TIMEOUT, YggEndpoint, handshake};
use crate::identity::PeerKey;
use crate::network::session::Origin;
use crate::network::session::control::exchange;
use crate::network::{
    AdmissionSlots, Allowlist, Answer, FALLBACK_PLACES, NetworkError, Refusal, Request, Session,
    observe,
};
#[cfg(test)]
use crate::path::{DialError, Dialer};

/// The wait before the first timed retry of a binding that was not opened; it doubles.
const RETRY_FIRST: Duration = Duration::from_secs(1);
/// Timed retries in a row; each change of a claim or of the table retries besides.
const RETRIES: u32 = 5;
/// How long a connection keeps the binding of its peer after it has closed, so that its close
/// frame leaves.
const CLOSE_FLUSH: Duration = Duration::from_secs(1);

/// A connection of the endpoint.
struct Carried {
    peer: [u8; 32],
    connection: Connection,
    /// Since when it has been seen closed.
    closed: Option<Instant>,
}

/// Claimed keys and their holders, the oldest claim first.
type Claims = Vec<([u8; 32], usize)>;

#[derive(Default)]
struct State {
    /// The keys claimed by lanes.
    claims: Claims,
    /// The keys claimed for control requests alone, which admits nothing.
    dial_only: Claims,
    carried: Vec<Carried>,
    /// The claimed keys that found every binding in use.
    crowded: Vec<[u8; 32]>,
}

impl State {
    fn claims_mut(&mut self, dial_only: bool) -> &mut Claims {
        if dial_only {
            &mut self.dial_only
        } else {
            &mut self.claims
        }
    }

    /// Notes what has closed and drops what closed [`CLOSE_FLUSH`] ago.
    fn sweep(&mut self, now: Instant) {
        self.carried.retain_mut(|carried| {
            if carried.closed.is_none() && carried.connection.close_reason().is_some() {
                carried.closed = Some(now);
            }
            carried.closed.is_none_or(|at| now < at + CLOSE_FLUSH)
        });
    }
}

#[derive(Default)]
struct Demand {
    state: Mutex<State>,
    changed: Notify,
    crowding: watch::Sender<()>,
    /// An owner follows the table; without one no connection is noted.
    followed: AtomicBool,
}

/// What the bindings of one payload endpoint are wanted for, shared with its dial handles. The
/// lock covers short lists only and is never held across an await.
#[derive(Clone, Default)]
pub(super) struct Bindings(Arc<Demand>);

impl Bindings {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn claim(&self, peer: [u8; 32]) -> YggClaim {
        self.hold(peer, false)
    }

    /// A claim for a control request, which needs no admission of the key.
    pub(super) fn claim_dial_only(&self, peer: [u8; 32]) -> YggClaim {
        self.hold(peer, true)
    }

    fn hold(&self, peer: [u8; 32], dial_only: bool) -> YggClaim {
        {
            let mut state = self.lock();
            let claims = state.claims_mut(dial_only);
            match claims.iter_mut().find(|claim| claim.0 == peer) {
                Some(claim) => claim.1 += 1,
                None => claims.push((peer, 1)),
            }
        }
        self.0.changed.notify_one();
        YggClaim {
            bindings: self.clone(),
            peer,
            dial_only,
        }
    }

    fn claimed(&self) -> Vec<[u8; 32]> {
        self.lock().claims.iter().map(|claim| claim.0).collect()
    }

    fn dial_only(&self) -> Vec<[u8; 32]> {
        self.lock().dial_only.iter().map(|claim| claim.0).collect()
    }

    /// Whether a control request holds a claim on `peer` now.
    pub(super) fn is_dial_only(&self, peer: &[u8; 32]) -> bool {
        self.lock().dial_only.iter().any(|claim| claim.0 == *peer)
    }

    /// Notes a connection of `peer`, which keeps its binding until it has closed.
    pub(super) fn carry(&self, peer: [u8; 32], connection: Connection) {
        if !self.0.followed.load(Ordering::Acquire) {
            return;
        }
        {
            let mut state = self.lock();
            state.sweep(Instant::now());
            state.carried.push(Carried {
                peer,
                connection,
                closed: None,
            });
        }
        self.0.changed.notify_one();
    }

    /// The peers that a connection keeps bound, the connections still open, and when the first
    /// closed one lets go.
    fn carried(&self) -> (Vec<[u8; 32]>, Vec<Connection>, Option<Instant>) {
        let mut state = self.lock();
        state.sweep(Instant::now());
        let peers = state.carried.iter().map(|carried| carried.peer).collect();
        let open = state
            .carried
            .iter()
            .filter(|carried| carried.closed.is_none());
        let open = open.map(|carried| carried.connection.clone()).collect();
        let closed = state.carried.iter().filter_map(|carried| carried.closed);
        (peers, open, closed.min().map(|at| at + CLOSE_FLUSH))
    }

    /// Publishes the claimed keys that get no binding.
    fn crowd(&self, keys: Vec<[u8; 32]>) {
        {
            let mut state = self.lock();
            if state.crowded == keys {
                return;
            }
            state.crowded = keys;
        }
        self.0.crowding.send_replace(());
    }

    /// Resolves once `peer` is claimed and finds every binding in use.
    /// cancel-safe: yes — the check is level-triggered.
    async fn crowded_out(&self, peer: &[u8; 32]) {
        let mut changes = self.0.crowding.subscribe();
        while !self.lock().crowded.contains(peer) {
            if changes.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
    }

    /// Lets go of the connections as the endpoint closes.
    pub(super) fn clear(&self) {
        self.lock().carried.clear();
    }
}

/// One hold on the payload binding of a key, released on drop: a lane's, or a control request's.
pub(crate) struct YggClaim {
    bindings: Bindings,
    peer: [u8; 32],
    dial_only: bool,
}

impl Drop for YggClaim {
    fn drop(&mut self) {
        {
            let mut state = self.bindings.lock();
            let claims = state.claims_mut(self.dial_only);
            if let Some(at) = claims.iter().position(|claim| claim.0 == self.peer) {
                claims[at].1 -= 1;
                if claims[at].1 == 0 {
                    claims.remove(at);
                }
            }
        }
        self.bindings.0.changed.notify_one();
    }
}

/// The dial side of a live Server's payload endpoint, lent to its lanes: the endpoint stays with
/// the Server, which also drives the pump. A clone shares the endpoint, the carrier, the live
/// allowed-key table and the admission pool; a dial after the close answers `Closed`.
#[derive(Clone)]
pub(crate) struct YggDial {
    inner: iroh::Endpoint,
    carrier: Arc<YggCarrier>,
    allowlist: Allowlist,
    slots: AdmissionSlots,
    bindings: Bindings,
}

impl YggDial {
    /// Asks for a binding of `peer` for as long as the claim is held. It is opened while the
    /// Server admits the key, unless all 16 bindings are in use.
    pub(crate) fn claim(&self, peer: PublicKey) -> YggClaim {
        self.bindings.claim(*peer.as_bytes())
    }

    /// The free session slots of the pool that a dial takes one of.
    pub(crate) fn free_slots(&self) -> usize {
        self.slots.available_permits()
    }

    /// Whether the Server admits `peer` now; a key that it does not has no standby.
    pub(crate) fn admits(&self, peer: PeerKey) -> bool {
        self.allowlist.contains(&peer)
    }

    /// Dials `peer` once its binding is there. A key that the Server does not admit is refused
    /// at once; a claimed key that finds every binding in use answers `Capacity`. A binding that
    /// is still opening is waited for, so the caller bounds the call. The session is closed by a
    /// removal with its sessions, as an accepted one.
    /// cancel-safe: NO — connection attempts may be completed remotely after cancellation.
    pub(crate) async fn connect(&self, peer: PublicKey) -> Result<Session, NetworkError> {
        let key = PeerKey::from_iroh(peer);
        if !self.admits(key) {
            return Err(NetworkError::AccessDenied);
        }
        let address = self.address(peer.as_bytes()).await?;
        let admission = self.slots.try_admit().map_err(|_| NetworkError::Capacity)?;
        let origin = Origin::new(PeerKey::from_iroh(self.inner.id()), &self.slots)
            .for_path(crate::path::PathKind::Yggdrasil);
        let mut session =
            handshake(&self.inner, &self.carrier, origin, admission, peer, address).await?;
        self.bindings
            .carry(*peer.as_bytes(), session.close_handle());
        let lease = self
            .allowlist
            .register_dialed(key, session.close_handle())
            .map_err(|refusal| match refusal {
                Refusal::Inactive => NetworkError::AccessDenied,
                Refusal::Full => NetworkError::Capacity,
            })?;
        session.attach_lease(lease);
        Ok(session)
    }

    /// The address of `peer` once its claimed binding is there; `Capacity` when every binding
    /// is in use.
    /// cancel-safe: yes — both waits are level-triggered.
    async fn address(&self, peer: &[u8; 32]) -> Result<CustomAddr, NetworkError> {
        let address = tokio::select! {
            biased;
            bound = self.carrier.bound(peer) => {
                bound.map_err(NetworkError::signaling_operation)?
            }
            () = self.bindings.crowded_out(peer) => return Err(NetworkError::Capacity),
        };
        if self.inner.is_closed() {
            return Err(NetworkError::Closed);
        }
        Ok(address)
    }

    /// Whether a control request to `peer` may claim a binding: the Server does not refuse the
    /// key, and need not allow it.
    pub(crate) fn may_ask(&self, peer: PeerKey) -> bool {
        !self.allowlist.refuses(peer.as_bytes())
    }

    /// One control request to `peer` over its binding, claimed for this call alone. The claim
    /// admits nothing: no data dial goes to the key, and nothing inbound from it is served
    /// unless the Server admits it. No binding for a refused key, or with every binding in
    /// use, is `Capacity`: a limit of this side, never a denial of the destination. A binding
    /// that is still opening is waited for, so the caller bounds the call.
    /// cancel-safe: NO — a request already sent may be acted on; the claim is released.
    pub(crate) async fn control_exchange(
        &self,
        peer: PeerKey,
        request: &Request,
    ) -> Result<Answer, NetworkError> {
        if !self.may_ask(peer) {
            return Err(NetworkError::Capacity);
        }
        let _claim = self.bindings.claim_dial_only(*peer.as_bytes());
        let address = self.address(peer.as_bytes()).await?;
        exchange(&self.inner, peer, TransportAddr::Custom(address), request).await
    }

    /// Resolves once the Server no longer admits `peer`.
    /// cancel-safe: yes — the check is level-triggered.
    pub(crate) async fn unadmitted(&self, peer: PublicKey) {
        let peer = PeerKey::from_iroh(peer);
        let mut changes = self.allowlist.changes();
        while self.allowlist.contains(&peer) {
            if changes.changed().await.is_err() {
                return;
            }
        }
    }

    /// Whether `peer` has a binding now.
    #[cfg(test)]
    pub(crate) fn is_bound(&self, peer: PublicKey) -> bool {
        self.carrier.peer_address(peer.as_bytes()).is_ok()
    }
}

impl YggEndpoint {
    /// The dial handle of this endpoint.
    pub(crate) fn dial_handle(&self) -> YggDial {
        YggDial {
            inner: self.inner.clone(),
            carrier: Arc::clone(&self.carrier),
            allowlist: self.allowlist.clone(),
            slots: self.slots.clone(),
            bindings: self.bindings.clone(),
        }
    }

    /// Keeps the payload bindings in step with the claims, the connections and the live table,
    /// until it is dropped. `bridge` is the one this endpoint was bound over.
    /// cancel-safe: yes — a dropped open revokes itself.
    pub(crate) fn follow_table(
        &self,
        bridge: Arc<YggBridge>,
    ) -> impl Future<Output = ()> + Send + use<> {
        self.bindings.0.followed.store(true, Ordering::Release);
        follow(
            Arc::clone(&self.carrier),
            bridge,
            self.allowlist.clone(),
            self.bindings.clone(),
        )
    }
}

async fn follow(
    carrier: Arc<YggCarrier>,
    bridge: Arc<YggBridge>,
    members: Allowlist,
    bindings: Bindings,
) {
    // Subscribed before the first read of the places, so no change is missed.
    let mut changes = members.changes();
    let mut retries = 0;
    loop {
        let places: Vec<[u8; 32]> = members.places().iter().map(|k| *k.as_bytes()).collect();
        let claimed = bindings.claimed();
        let mut dial_only = bindings.dial_only();
        dial_only.retain(|peer| !members.refuses(peer));
        let (carried, open, flushed) = bindings.carried();
        let admitted = |peer: &[u8; 32]| members.contains_bytes(peer);
        let bound = |peer: &[u8; 32]| carrier.peer_address(peer).is_ok();
        let wanted = wanted(&claimed, &dial_only, &places, &carried, admitted, bound);
        let asked = claimed.iter().filter(|peer| admitted(peer));
        let left_out = asked
            .chain(&dial_only)
            .filter(|peer| !wanted.contains(peer));
        bindings.crowd(left_out.copied().collect());
        let applied = carrier
            .set_peers(&bridge, &wanted, HANDSHAKE_TIMEOUT)
            .await
            .is_ok();
        if applied {
            retries = 0;
        } else {
            observe::emit_str("shaar: ygg payload binding unavailable");
        }
        // The end of a connection wakes the owner.
        let mut ends: FuturesUnordered<_> = open.iter().map(|c| c.closed()).collect();
        tokio::select! {
            () = bindings.0.changed.notified() => {}
            Ok(()) = changes.changed() => {}
            Some(_) = ends.next() => {}
            () = sleep_until(flushed.unwrap_or_else(Instant::now)), if flushed.is_some() => {}
            () = sleep(RETRY_FIRST * (1 << retries)), if !applied && retries < RETRIES => {
                retries += 1;
            }
        }
    }
}

/// The keys to bind, each once and at most 16, what must not be cut first: the admitted claimed
/// keys that are bound, the bound keys that a connection keeps (also a removed or refused one),
/// the other admitted claimed keys, the dial-only keys, then the places. An idle place holder is
/// displaced first.
fn wanted(
    claimed: &[[u8; 32]],
    dial_only: &[[u8; 32]],
    places: &[[u8; 32]],
    carried: &[[u8; 32]],
    admitted: impl Fn(&[u8; 32]) -> bool,
    bound: impl Fn(&[u8; 32]) -> bool,
) -> Vec<[u8; 32]> {
    let held = claimed.iter().filter(|peer| admitted(peer) && bound(peer));
    let alive = carried.iter().filter(|peer| bound(peer));
    let asked = claimed.iter().filter(|peer| admitted(peer));
    let mut wanted: Vec<[u8; 32]> = Vec::with_capacity(FALLBACK_PLACES);
    for peer in held
        .chain(alive)
        .chain(asked)
        .chain(dial_only)
        .chain(places)
    {
        if wanted.len() < FALLBACK_PLACES && !wanted.contains(peer) {
            wanted.push(*peer);
        }
    }
    wanted
}

/// Construction refused: the caller gets both owners back to close them in order.
#[cfg(test)]
pub(crate) struct Rejected {
    pub(crate) error: NetworkError,
    pub(crate) endpoint: YggEndpoint,
    pub(crate) pump: YggPump,
}

#[cfg(test)]
impl fmt::Debug for Rejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rejected")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// Yggdrasil fallback route to one pinned, allowlisted peer for the path owner.
///
/// It owns the endpoint and its pump as a pair and spawns nothing itself; the
/// pump's retained writer starts on the first poll of `pump.run()`, which `dial`
/// and `lost` drive. The caller closes the borrowed `YggBridge` last, after
/// `close()` has returned `Ok`, because the carrier holds capabilities on it.
#[cfg(test)]
pub(crate) struct YggFallback {
    endpoint: YggEndpoint,
    pump: YggPump,
    peer: PublicKey,
    closed: bool,
}

#[cfg(test)]
impl YggFallback {
    /// Outbound authority needs the allowlist, so a peer outside it is refused here.
    pub(crate) fn new(
        endpoint: YggEndpoint,
        pump: YggPump,
        peer: PublicKey,
    ) -> Result<Self, Box<Rejected>> {
        if !endpoint.allowlist.contains(&PeerKey::from_iroh(peer)) {
            return Err(Box::new(Rejected {
                error: NetworkError::AccessDenied,
                endpoint,
                pump,
            }));
        }
        Ok(Self {
            endpoint,
            pump,
            peer,
            closed: false,
        })
    }

    /// Clone of the endpoint admission semaphore, to prove charges are released.
    #[cfg(test)]
    pub(super) fn slots(&self) -> crate::network::AdmissionSlots {
        self.endpoint.slots.clone()
    }

    /// Custom address of a peer, for path-frame oracles in tests.
    #[cfg(test)]
    pub(super) fn peer_address(
        &self,
        peer: &PublicKey,
    ) -> Result<iroh_base::CustomAddr, NetworkError> {
        self.endpoint.peer_address(peer)
    }

    /// Local endpoint identity, for tests that pair two fallbacks.
    #[cfg(test)]
    pub(super) fn endpoint_id(&self) -> PublicKey {
        self.endpoint.id()
    }
}

#[cfg(test)]
impl Dialer for YggFallback {
    type Link = Session;

    /// A pump that finishes means the carrier writer is gone, so no route can work.
    /// A session completed after `deadline` is dropped (closing it), never returned.
    async fn dial(&mut self, deadline: Instant) -> Result<Session, DialError> {
        if self.closed {
            return Err(DialError);
        }
        let peer = self.peer;
        let connected = timeout_at(deadline, async {
            tokio::select! {
                biased;
                _ = self.pump.run() => Err(DialError),
                result = self.endpoint.connect(peer) => result.map_err(|_| DialError),
            }
        })
        .await
        .map_err(|_| DialError)??;
        // timeout_at polls the inner future first, so it can win a tie with the deadline.
        if Instant::now() >= deadline {
            return Err(DialError);
        }
        Ok(connected)
    }

    /// Level-triggered: a closed session or a stopped writer both read as lost.
    /// cancel-safe: yes — `closed` and `run` retain no event.
    async fn lost(&mut self, link: &Session) {
        tokio::select! {
            _ = link.closed() => {}
            _ = self.pump.run() => {}
        }
    }

    /// Drains the endpoint, then joins the pump; both owners keep progress across
    /// cancellation, so a repeated call resumes. Success is remembered.
    /// cancel-safe: yes
    async fn close(&mut self) -> Result<(), DialError> {
        if self.closed {
            return Ok(());
        }
        self.endpoint
            .close(&mut self.pump)
            .await
            .map_err(|_| DialError)?;
        self.closed = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_alive_is_cut_and_an_idle_place_holder_is_displaced_first() {
        let key = |tag: u8| [tag; 32];
        let places: Vec<_> = (1..=16).map(key).collect();
        let admitted = |peer: &[u8; 32]| peer[0] != 40;
        let in_places = |peer: &[u8; 32]| peer[0] <= 16;
        assert_eq!(wanted(&[], &[], &places, &[], admitted, in_places), places);
        // A claim outside the places takes the last idle place; a refused one takes none.
        let claimed = [key(30), key(40), key(3)];
        let taken = wanted(&claimed, &[], &places, &[], admitted, in_places);
        assert_eq!(taken.len(), 16);
        assert_eq!(taken[..3], [key(3), key(30), key(1)]);
        assert!(!taken.contains(&key(40)) && !taken.contains(&key(16)));
        // The last place holder has a connection: the idle one before it goes instead.
        let taken = wanted(&claimed, &[], &places, &[key(16)], admitted, in_places);
        assert!(taken.contains(&key(16)) && !taken.contains(&key(15)));
        // A refused key that a connection keeps stays; an unbound one is not opened for it.
        let kept = [key(40), key(41)];
        let bound = |peer: &[u8; 32]| peer[0] <= 16 || peer[0] == 40;
        let taken = wanted(&[], &[], &places, &kept, admitted, bound);
        assert_eq!(taken[0], key(40));
        assert!(!taken.contains(&key(41)));
        // All 16 carry something: a new claim gets no binding.
        let full = wanted(&[key(30)], &[], &places, &places, admitted, in_places);
        assert_eq!(full, places);
    }

    #[test]
    fn a_dial_only_key_comes_after_admitted_claims_and_before_idle_places() {
        let key = |tag: u8| [tag; 32];
        let places: Vec<_> = (1..=16).map(key).collect();
        let admitted = |peer: &[u8; 32]| peer[0] < 40;
        let in_places = |peer: &[u8; 32]| peer[0] <= 16;
        // Of the lane claims 30 is admitted and 40 is not; the dial-only 41 is not either.
        let claimed = [key(40), key(30)];
        let taken = wanted(&claimed, &[key(41)], &places, &[], admitted, in_places);
        assert_eq!(taken.len(), 16);
        assert_eq!(taken[..3], [key(30), key(41), key(1)]);
        assert!(
            !taken.contains(&key(40)),
            "a lane claim alone binds nothing"
        );
        assert!(!taken.contains(&key(15)) && !taken.contains(&key(16)));
        // Every binding carries a connection: the dial-only key gets none.
        let full = wanted(&[], &[key(41)], &places, &places, admitted, in_places);
        assert_eq!(full, places);
    }

    #[test]
    fn a_claim_lasts_while_one_holder_has_it() {
        let bindings = Bindings::default();
        let (first, second) = (bindings.claim([1; 32]), bindings.claim([2; 32]));
        let again = bindings.claim([1; 32]);
        drop(first);
        assert_eq!(bindings.claimed(), [[1; 32], [2; 32]]);
        drop(again);
        assert_eq!(bindings.claimed(), [[2; 32]]);
        drop(second);
        assert!(bindings.claimed().is_empty());
    }

    #[tokio::test]
    async fn a_claim_that_finds_every_binding_in_use_is_told_so() {
        let bindings = Bindings::default();
        let mut told = Box::pin(bindings.crowded_out(&[7; 32]));
        assert!(futures::poll!(told.as_mut()).is_pending());
        bindings.crowd(vec![[8; 32]]);
        assert!(futures::poll!(told.as_mut()).is_pending());
        bindings.crowd(vec![[7; 32], [8; 32]]);
        assert!(futures::poll!(told.as_mut()).is_ready());
    }
}
