use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use iroh_base::PublicKey;
use shaar_ygg::{YggBridge, YggCarrier, YggPump};
use tokio::sync::Notify;
use tokio::time::{Instant, timeout_at};

use super::{HANDSHAKE_TIMEOUT, YggEndpoint, handshake};
use crate::identity::PeerKey;
use crate::network::session::Origin;
use crate::network::{AdmissionSlots, Allowlist, FALLBACK_PLACES, NetworkError, Session, observe};
use crate::path::{DialError, Dialer};

/// The wait before the first timed retry of a binding that was not opened; it doubles.
const RETRY_FIRST: Duration = Duration::from_secs(1);
/// Timed retries in a row; each change of a claim or of the table retries besides.
const RETRIES: u32 = 5;

/// The claimed keys and their holders, the oldest claim first.
#[derive(Default)]
struct ClaimState {
    held: Mutex<Vec<([u8; 32], usize)>>,
    changed: Notify,
}

/// The claims of one payload endpoint, shared with its dial handles. The lock covers the short
/// list only and is never held across an await.
#[derive(Clone, Default)]
pub(super) struct Claims(Arc<ClaimState>);

impl Claims {
    fn lock(&self) -> MutexGuard<'_, Vec<([u8; 32], usize)>> {
        self.0.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn claim(&self, peer: [u8; 32]) -> YggClaim {
        {
            let mut held = self.lock();
            match held.iter_mut().find(|claim| claim.0 == peer) {
                Some(claim) => claim.1 += 1,
                None => held.push((peer, 1)),
            }
        }
        self.0.changed.notify_one();
        YggClaim {
            claims: self.clone(),
            peer,
        }
    }

    fn keys(&self) -> Vec<[u8; 32]> {
        self.lock().iter().map(|claim| claim.0).collect()
    }
}

/// One lane's hold on the payload binding of a key, released on drop.
pub(crate) struct YggClaim {
    claims: Claims,
    peer: [u8; 32],
}

impl Drop for YggClaim {
    fn drop(&mut self) {
        {
            let mut held = self.claims.lock();
            if let Some(at) = held.iter().position(|claim| claim.0 == self.peer) {
                held[at].1 -= 1;
                if held[at].1 == 0 {
                    held.remove(at);
                }
            }
        }
        self.claims.0.changed.notify_one();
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
    claims: Claims,
}

impl YggDial {
    /// Asks for a binding of `peer` for as long as the claim is held. It is opened while the
    /// Server admits the key, within the bound of 16 bindings.
    pub(crate) fn claim(&self, peer: PublicKey) -> YggClaim {
        self.claims.claim(*peer.as_bytes())
    }

    /// Dials `peer` once its binding is there; a key that the Server does not admit is refused
    /// at once. Without a binding it waits, so the caller bounds the call.
    /// cancel-safe: NO — connection attempts may be completed remotely after cancellation.
    pub(crate) async fn connect(&self, peer: PublicKey) -> Result<Session, NetworkError> {
        if !self.allowlist.contains(&PeerKey::from_iroh(peer)) {
            return Err(NetworkError::AccessDenied);
        }
        let address = self
            .carrier
            .bound(peer.as_bytes())
            .await
            .map_err(NetworkError::signaling_operation)?;
        if self.inner.is_closed() {
            return Err(NetworkError::Closed);
        }
        let admission = self.slots.try_admit().map_err(|_| NetworkError::Capacity)?;
        let origin = Origin::new(PeerKey::from_iroh(self.inner.id()), &self.slots);
        handshake(&self.inner, &self.carrier, origin, admission, peer, address).await
    }

    /// Resolves once `peer` has no binding: nothing reaches it over Yggdrasil then.
    /// cancel-safe: yes — the check is level-triggered.
    pub(crate) async fn unbound(&self, peer: PublicKey) {
        self.carrier.unbound(peer.as_bytes()).await;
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
            claims: self.claims.clone(),
        }
    }

    /// Keeps the payload bindings in step with the claims and the live table, until it is
    /// dropped: an admitted claimed key first, then the fallback places, at most 16. `bridge` is
    /// the one this endpoint was bound over.
    /// cancel-safe: yes — a dropped open revokes itself.
    pub(crate) fn follow_table(
        &self,
        bridge: Arc<YggBridge>,
    ) -> impl Future<Output = ()> + Send + use<> {
        follow(
            Arc::clone(&self.carrier),
            bridge,
            self.allowlist.clone(),
            self.claims.clone(),
        )
    }
}

async fn follow(
    carrier: Arc<YggCarrier>,
    bridge: Arc<YggBridge>,
    members: Allowlist,
    claims: Claims,
) {
    // Subscribed before the first read of the places, so no change is missed.
    let mut changes = members.changes();
    let mut retries = 0;
    loop {
        let places: Vec<[u8; 32]> = members.places().iter().map(|k| *k.as_bytes()).collect();
        let admitted = |peer: &[u8; 32]| members.contains_bytes(peer);
        let wanted = wanted(&claims.keys(), admitted, &places);
        let applied = carrier
            .set_peers(&bridge, &wanted, HANDSHAKE_TIMEOUT)
            .await
            .is_ok();
        if applied {
            retries = 0;
        } else {
            observe::emit_str("shaar: ygg payload binding unavailable");
        }
        tokio::select! {
            () = claims.0.changed.notified() => {}
            Ok(()) = changes.changed() => {}
            () = tokio::time::sleep(RETRY_FIRST * (1 << retries)),
                if !applied && retries < RETRIES =>
            {
                retries += 1;
            }
        }
    }
}

/// The keys to bind: the admitted claimed ones, then the places, each once, at most 16.
fn wanted(
    claimed: &[[u8; 32]],
    admitted: impl Fn(&[u8; 32]) -> bool,
    places: &[[u8; 32]],
) -> Vec<[u8; 32]> {
    let mut wanted: Vec<[u8; 32]> = Vec::with_capacity(FALLBACK_PLACES);
    for peer in claimed.iter().filter(|peer| admitted(peer)).chain(places) {
        if wanted.len() < FALLBACK_PLACES && !wanted.contains(peer) {
            wanted.push(*peer);
        }
    }
    wanted
}

/// Construction refused: the caller gets both owners back to close them in order.
pub(crate) struct Rejected {
    pub(crate) error: NetworkError,
    pub(crate) endpoint: YggEndpoint,
    pub(crate) pump: YggPump,
}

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
pub(crate) struct YggFallback {
    endpoint: YggEndpoint,
    pump: YggPump,
    peer: PublicKey,
    closed: bool,
}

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
    use super::super::tests::{config, identity, listener};
    use super::*;
    use crate::network::Limits;
    use shaar_ygg::YggTransport;

    #[test]
    fn claimed_admitted_keys_come_first_then_the_places_and_never_more_than_sixteen() {
        let key = |tag: u8| [tag; 32];
        let places: Vec<_> = (1..=16).map(key).collect();
        let admitted = |peer: &[u8; 32]| peer[0] != 40;
        let none = wanted(&[], admitted, &places);
        assert_eq!(none, places);
        // A claim outside the places takes the place of the last one; a refused claim none.
        let claimed = [key(30), key(40), key(3)];
        let taken = wanted(&claimed, admitted, &places);
        assert_eq!(taken.len(), 16);
        assert_eq!(taken[..3], [key(30), key(3), key(1)]);
        assert!(!taken.contains(&key(40)) && !taken.contains(&key(16)));
        let many: Vec<_> = (50..=80).map(key).collect();
        assert_eq!(wanted(&many, admitted, &places), many[..16]);
    }

    #[test]
    fn a_claim_lasts_while_one_holder_has_it() {
        let claims = Claims::default();
        let (first, second) = (claims.claim([1; 32]), claims.claim([2; 32]));
        let again = claims.claim([1; 32]);
        drop(first);
        assert_eq!(claims.keys(), [[1; 32], [2; 32]]);
        drop(again);
        assert_eq!(claims.keys(), [[2; 32]]);
        drop(second);
        assert!(claims.keys().is_empty());
    }

    #[tokio::test]
    async fn rejected_peer_returns_both_owners_for_joined_cleanup() {
        tokio::time::timeout(Duration::from_secs(30), async {
            let local = identity(0xCA);
            let allowed = identity(0xCB).transport_key().public();
            let denied = identity(0xCC).transport_key().public();
            let (transport, port) = listener(0xCA).await;
            let bridge = YggBridge::new(transport, []);
            let (endpoint, pump) = YggEndpoint::bind(
                &local,
                &bridge,
                Allowlist::new(&[PeerKey::from_iroh(allowed)]).unwrap(),
                Limits::new(1).unwrap(),
            )
            .await
            .unwrap();
            let address = endpoint.peer_address(&allowed).unwrap();
            let rejected = match YggFallback::new(endpoint, pump, denied) {
                Err(rejected) => rejected,
                Ok(_) => panic!("forbidden fallback peer was accepted"),
            };
            let Rejected {
                error,
                mut endpoint,
                mut pump,
            } = *rejected;
            assert!(matches!(error, NetworkError::AccessDenied));
            assert_eq!(endpoint.slots.available_permits(), 1);
            assert_eq!(
                endpoint.carrier.authenticated_peer(&address).unwrap(),
                *allowed.as_bytes()
            );
            endpoint.close(&mut pump).await.unwrap();
            assert!(endpoint.carrier.authenticated_peer(&address).is_err());
            bridge.close().await.unwrap();
            let replacement = YggTransport::start(config(
                0xCA,
                vec![format!("tcp://127.0.0.1:{port}")],
                vec![],
            ))
            .await
            .unwrap();
            replacement.close().await.unwrap();
        })
        .await
        .expect("rejected fallback cleanup deadline");
    }
}
