//! The observable lifecycle control of a running Server, plus domain-separated
//! signing and key-rotation proofs for the SDK identity.
//!
//! Every signature covers an unambiguous encoding: one length byte, the
//! domain's fixed ASCII tag, then the message. A signature made under one
//! domain never verifies under another. Signing happens inside `Identity`;
//! the seed never leaves it.

pub(in crate::startup::facade) mod access;
pub(in crate::startup::facade) mod address;
pub(in crate::startup::facade) mod control;
mod planner;
pub(in crate::startup::facade) mod rotation;
#[cfg(test)]
mod tests;

use crate::identity::{Identity, PeerKey};

pub use crate::network::{KeyAccess, RotationOffer, RotationOfferError, RotationPhase};
pub use access::{AccessError, SessionClose};
pub use address::{
    AddressError, AddressId, AddressInfo, AddressRegistry, DEFAULT_LIVE_LIMIT, HARD_LIVE_LIMIT,
};
pub use control::{
    ControlError, PublicationFailure, PublicationOutcome, ServerControl, ServerEvent, ServingState,
};
pub use planner::{
    Contact, ContactState, Grouping, PlanError, RotationBounds, RotationGroup, RotationPlan,
    RotationRequest, RotationTarget, plan_rotation,
};
pub use rotation::client::{RotationFailure, RotationNotice, VerifiedRotation};
pub use rotation::desk::RotationConfirm;
pub use rotation::driver::{
    ContactProgress, GroupFailure, GroupStatus, JournalSeal, RotationHost, RotationStage,
    RotationStatus, RotationView, Rotator, RotatorError, TargetFailure, TargetRequest,
    TargetServer,
};
pub use rotation::{KeyRotationProof, RotationError};

/// The protocol domain a signature is bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Domain {
    /// Internal control messages.
    Control,
    /// Key-rotation proofs.
    Rotation,
    /// Share cards that identify a key to a contact.
    ShareCard,
    /// Session proofs that bind a live session to a key.
    SessionProof,
}

impl Domain {
    fn tag(self) -> &'static str {
        match self {
            Self::Control => "shaar/sign/control/1",
            Self::Rotation => "shaar/sign/rotation/1",
            Self::ShareCard => "shaar/sign/share-card/1",
            Self::SessionProof => "shaar/sign/session-proof/1",
        }
    }
}

/// A 64-byte Ed25519 signature produced by [`Identity::sign`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature([u8; 64]);

impl Signature {
    /// Wraps 64 raw signature bytes; the bytes are checked only on verification.
    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// The 64 raw signature bytes.
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

/// The domain tag, its one-byte length and the message, in that order.
fn signed_bytes(domain: Domain, message: &[u8]) -> Vec<u8> {
    let tag = domain.tag().as_bytes();
    let mut signed = Vec::with_capacity(1 + tag.len() + message.len());
    signed.push(u8::try_from(tag.len()).expect("domain tag length fits in one byte"));
    signed.extend_from_slice(tag);
    signed.extend_from_slice(message);
    signed
}

impl Identity {
    /// Signs `message` under `domain` without exposing the seed.
    pub fn sign(&self, domain: Domain, message: &[u8]) -> Signature {
        let signed = signed_bytes(domain, message);
        let signature = self.transport_key().sign(&signed);
        Signature(signature.to_bytes())
    }
}

impl PeerKey {
    /// Verifies `signature` over `message` under `domain` using strict Ed25519 verification.
    pub fn verify(&self, domain: Domain, message: &[u8], signature: &Signature) -> bool {
        let Ok(signature) = iroh_base::Signature::try_from(&signature.0[..]) else {
            return false;
        };
        let signed = signed_bytes(domain, message);
        let key = *self;
        key.to_iroh().verify(&signed, &signature).is_ok()
    }
}
