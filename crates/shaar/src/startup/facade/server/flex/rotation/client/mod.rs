//! The contact's side of a rotation (FLEX-L4c): ask the trusted old key whether
//! it moved, check its proof, and send the signed acceptance only after the
//! target admitted us. Every request goes over the control channel, so it takes
//! no data session slot and touches no lane. Nothing is stored here.

#[cfg(test)]
mod tests;

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::time::{Instant, sleep, timeout, timeout_at};

use super::super::Domain;
use super::desk::{MAX_PROOF_VALIDITY, acceptance_message, unix_now};
use super::{KeyRotationProof, RotationError};
use crate::identity::{Identity, PeerKey};
use crate::network::{
    Acceptance, Allowlist, Answer, Endpoint, FailureKind, Limits, NativeDial, NetworkError,
    Request, RotationOffer,
};
use crate::startup::facade::server::peer::Route;
use crate::startup::facade::{Peer, PeerError, PeerTarget, SdkError};

/// Most attempts of one request that a Server refuses for capacity.
const ATTEMPTS: u32 = 4;
/// The first pause between attempts, doubled each time: 1.4 s in all, longer than the
/// second for which a Server holds the slot of an answered connection.
const BACKOFF: Duration = Duration::from_millis(200);
/// The bound of one request to one destination, attempts and candidates included.
const EXCHANGE_BOUND: Duration = Duration::from_secs(20);
/// The bound of one candidate address of a key-only destination.
const CANDIDATE_BOUND: Duration = Duration::from_secs(10);
/// The longest wait for the drain of a direct request's own socket.
const CLOSE_BOUND: Duration = Duration::from_secs(2);

/// What the old key answered when asked whether it moved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotationNotice {
    /// It offers this contact no move.
    NotOffered,
    /// It offers a move whose proof passed every check; accepting is the program's choice.
    Offered(VerifiedRotation),
    /// It offered a move whose window has ended.
    WindowClosed,
}

/// An offer of the trusted old key that passed every check, bound to that key and to
/// the contact that asked; only [`Peer::ask_rotation`] makes one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VerifiedRotation {
    rotation_id: [u8; 16],
    old: PeerKey,
    target: PeerKey,
    contact: PeerKey,
    not_after: u64,
}

impl VerifiedRotation {
    /// The identifier of the rotation.
    pub fn rotation_id(&self) -> [u8; 16] {
        self.rotation_id
    }

    /// The trusted key that offered the move.
    pub fn old(&self) -> PeerKey {
        self.old
    }

    /// The key the contact is asked to move to.
    pub fn target(&self) -> PeerKey {
        self.target
    }

    /// The last Unix second at which the proof of this offer was valid.
    pub fn not_after(&self) -> u64 {
        self.not_after
    }
}

impl fmt::Debug for VerifiedRotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedRotation")
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

/// Why a rotation was not offered or not accepted; the program keeps the old key.
/// No variant carries a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RotationFailure {
    /// The proof sent by the old key failed a check.
    Proof(RotationError),
    /// The offer was verified for another own key, old key or target.
    OtherKeys,
    /// The target was not reached; no acceptance was sent.
    TargetUnreachable,
    /// The target does not admit this key; no acceptance was sent.
    TargetDenied,
    /// The old key has no offer to accept.
    NoRotation,
    /// The offer was replaced or withdrawn; ask again.
    Stale,
    /// The old key refused the request.
    Refused,
    /// The window of the offer has ended.
    WindowClosed,
}

impl fmt::Display for RotationFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Proof(error) => write!(f, "{error}"),
            Self::OtherKeys => f.write_str("the rotation offer belongs to other keys"),
            Self::TargetUnreachable => f.write_str("the rotation target was not reached"),
            Self::TargetDenied => f.write_str("the rotation target does not admit this key"),
            Self::NoRotation => f.write_str("there is no rotation to accept"),
            Self::Stale => f.write_str("the rotation offer is no longer current"),
            Self::Refused => f.write_str("the rotation request was refused"),
            Self::WindowClosed => f.write_str("the rotation window has ended"),
        }
    }
}

impl std::error::Error for RotationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Proof(error) => Some(error),
            _ => None,
        }
    }
}

impl Peer {
    /// Asks the address at `old`, under the key this program already trusts, whether
    /// it moved. The TLS peer is pinned to `old.key()`, and an offer is returned only
    /// after its proof passed every check: issued by that key, for this Peer's key,
    /// non-zero rotation id, a target that is neither of the two, a valid signature,
    /// inside its time window (300 s of clock skew) and valid for at most one hour.
    /// Nothing is accepted or stored.
    ///
    /// A key-only `old` needs a composed Peer and is dialed natively, as
    /// [`Peer::connect`] does. A failed check is `SdkError::Rotation`; a failure to ask
    /// is `SdkError::Network`, `Peer` or `Closed`.
    ///
    /// Bounds: the lookup of a key-only destination 30 s, the request 20 s with up to
    /// four attempts while the Server is at capacity, a Direct socket 20 s to bind and
    /// 2 s to close.
    /// cancel-safe: a dropped call changes nothing and leaves nothing running; the old
    /// address may keep this contact's control slot for a few seconds.
    pub async fn ask_rotation(&self, old: PeerTarget) -> Result<RotationNotice, SdkError> {
        let route = self.route(old).await?;
        match self.request(old.key(), &route, &Request::AskProof).await? {
            Answer::NoRotation => Ok(RotationNotice::NotOffered),
            Answer::Proof(wire) => verify_offer(&wire, unix_now(), &old.key(), &self.address())
                .map(RotationNotice::Offered)
                .map_err(|error| RotationFailure::Proof(error).into()),
            Answer::WindowClosed => Ok(RotationNotice::WindowClosed),
            Answer::Refused => Err(RotationFailure::Refused.into()),
            Answer::Accepted | Answer::Stale => Err(SdkError::Network(NetworkError::Protocol)),
        }
    }

    /// Accepts `offer`: first proves that `target` is reachable under the offered key
    /// and admits this Peer (a control request to it, no data session and no
    /// application handler), then sends the signed acceptance to `old`. `Ok` means the
    /// old address answered that the contact moved. Declining needs no call.
    ///
    /// `old` and `target` must name the keys of the offer, and the offer must have
    /// been verified by a Peer with this key (`RotationFailure::OtherKeys`). Every
    /// `RotationFailure` means: keep the old key. After any other error the
    /// acceptance may or may not have been recorded; calling again with the same
    /// offer is safe. The old address decides about the window: a repeat of a recorded
    /// acceptance succeeds after it.
    ///
    /// Bounds: as for [`Peer::ask_rotation`], once for `target` and once for `old`.
    /// cancel-safe: NO — a dropped call leaves nothing running, but an acceptance
    /// already sent may be recorded; call again with the same offer to learn it.
    pub async fn accept_rotation(
        &self,
        offer: &VerifiedRotation,
        old: PeerTarget,
        target: PeerTarget,
    ) -> Result<(), SdkError> {
        let own = self.address();
        if offer.contact != own || offer.old != old.key() || offer.target != target.key() {
            return Err(RotationFailure::OtherKeys.into());
        }
        // Both routes are known before anything is asked of either.
        let old_route = self.route(old).await?;
        let target_route = self.route(target).await.map_err(target_failure)?;
        // An answer on the control channel means that the target admits this key.
        self.request(offer.target, &target_route, &Request::AskProof)
            .await
            .map_err(target_failure)?;
        let named = RotationOffer {
            rotation_id: offer.rotation_id,
            target: offer.target,
            window_end: offer.not_after,
        };
        let message = acceptance_message(&named, &offer.old, &own);
        let request = Request::Accept(Acceptance {
            rotation_id: offer.rotation_id,
            new: *offer.target.as_bytes(),
            signature: *self.identity().sign(Domain::Control, &message).as_bytes(),
        });
        let failure = match self.request(offer.old, &old_route, &request).await? {
            Answer::Accepted => return Ok(()),
            Answer::Stale => RotationFailure::Stale,
            Answer::Refused => RotationFailure::Refused,
            Answer::WindowClosed => RotationFailure::WindowClosed,
            Answer::NoRotation => RotationFailure::NoRotation,
            Answer::Proof(_) => return Err(SdkError::Network(NetworkError::Protocol)),
        };
        Err(failure.into())
    }

    /// One control request to `peer` along `route`.
    async fn request(
        &self,
        peer: PeerKey,
        route: &Route,
        request: &Request,
    ) -> Result<Answer, SdkError> {
        let answer = match route {
            Route::Direct(address) => {
                from_own_socket(self.identity(), peer, *address, request).await
            }
            Route::Native(dial, addresses) => walk(dial, addresses, peer, request).await,
        };
        answer.map_err(SdkError::Network)
    }
}

/// Every check of a proof that the old key `old` sent to the contact `own`, at `now`.
fn verify_offer(
    wire: &[u8],
    now: u64,
    old: &PeerKey,
    own: &PeerKey,
) -> Result<VerifiedRotation, RotationError> {
    let proof = KeyRotationProof::from_bytes(wire)?;
    proof.verify(now, old, own)?;
    let rotation_id = proof.rotation_id();
    // `verify` proved that `not_after` is past `issued_at`.
    if rotation_id == [0; 16]
        || proof.not_after() - proof.issued_at() > MAX_PROOF_VALIDITY.as_secs()
    {
        return Err(RotationError::Invalid);
    }
    let target = proof.new();
    if target == *old || target == *own {
        return Err(RotationError::SameKey);
    }
    Ok(VerifiedRotation {
        rotation_id,
        old: *old,
        target,
        contact: *own,
        not_after: proof.not_after(),
    })
}

/// A failure on the way to the target: nothing was sent to the old key.
fn target_failure(error: SdkError) -> SdkError {
    match error {
        SdkError::Closed | SdkError::Peer(PeerError::NotComposed) => error,
        SdkError::Network(NetworkError::AccessDenied) => RotationFailure::TargetDenied.into(),
        _ => RotationFailure::TargetUnreachable.into(),
    }
}

/// A request from a socket of its own, closed before this returns.
async fn from_own_socket(
    identity: &Identity,
    peer: PeerKey,
    address: SocketAddr,
    request: &Request,
) -> Result<Answer, NetworkError> {
    let bind: SocketAddr = if address.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let binding = Endpoint::bind(identity, bind, Allowlist::default(), Limits::new(1)?);
    let endpoint = timeout(EXCHANGE_BOUND, binding)
        .await
        .map_err(|_| NetworkError::Deadline)??;
    let dial = endpoint.dial_handle();
    let answer = timeout(EXCHANGE_BOUND, persist(&dial, peer, address, request)).await;
    let _ = timeout(CLOSE_BOUND, endpoint.close()).await;
    answer.unwrap_or(Err(NetworkError::Deadline))
}

/// The record candidates in order from the Server's socket, as a key-only lane dials.
async fn walk(
    dial: &NativeDial,
    addresses: &[SocketAddr],
    peer: PeerKey,
    request: &Request,
) -> Result<Answer, NetworkError> {
    let deadline = Instant::now() + EXCHANGE_BOUND;
    let mut failure = NetworkError::Closed;
    for &address in addresses {
        let candidate = timeout(CANDIDATE_BOUND, persist(dial, peer, address, request));
        let Ok(outcome) = timeout_at(deadline, candidate).await else {
            return Err(NetworkError::Deadline);
        };
        match outcome.unwrap_or(Err(NetworkError::Deadline)) {
            Ok(answer) => return Ok(answer),
            // The TLS key is pinned, so a refusal is the destination's own and final.
            Err(NetworkError::AccessDenied) => return Err(NetworkError::AccessDenied),
            Err(error) => failure = error,
        }
    }
    Err(failure)
}

/// One exchange, again after a pause while the Server refuses for capacity: it holds
/// one control connection per contact and a few in all. Every request is idempotent.
async fn persist(
    dial: &NativeDial,
    peer: PeerKey,
    address: SocketAddr,
    request: &Request,
) -> Result<Answer, NetworkError> {
    let mut pause = BACKOFF;
    let mut attempt = 1;
    loop {
        match dial.control_exchange(peer, address, request).await {
            Err(error) if attempt < ATTEMPTS && refused_for_now(error) => {
                sleep(pause).await;
                pause *= 2;
                attempt += 1;
            }
            outcome => return outcome,
        }
    }
}

/// The shapes a capacity refusal of the control channel takes on the asking side.
fn refused_for_now(error: NetworkError) -> bool {
    matches!(
        error,
        NetworkError::Protocol
            | NetworkError::Closed
            | NetworkError::Connect {
                kind: FailureKind::Closed
            }
            | NetworkError::Handshake {
                kind: FailureKind::Closed
            }
    )
}
