//! Audience-bound key-rotation proofs and both sides of a rotation: the desk
//! that answers a contact's control requests, the public access calls of the
//! Server, and the contact's ask and accept.
//!
//! A proof states only that the old key authorised the new key for one
//! contact until `not_after`; liveness of the new key is the application's
//! separate check. The clock is never read here: the caller supplies `now`.

mod access;
pub(in crate::startup::facade) mod client;
pub(in crate::startup::facade) mod desk;
pub(in crate::startup::facade) mod driver;
mod run;

use std::fmt;

use super::{Domain, Signature};
use crate::identity::{Identity, PeerKey};

const CLOCK_SKEW_SECONDS: u64 = 300;
const MAX_VALIDITY_SECONDS: u64 = 30 * 24 * 60 * 60;

const WIRE_BYTES: usize = 192;
const SIGNED_BYTES: usize = 128;
const OLD_OFFSET: usize = 16;
const NEW_OFFSET: usize = 48;
const AUDIENCE_OFFSET: usize = 80;
const ISSUED_OFFSET: usize = 112;
const NOT_AFTER_OFFSET: usize = 120;
const SIGNATURE_OFFSET: usize = 128;

/// Why a rotation proof could not be created, decoded or verified; carries no
/// key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RotationError {
    /// The validity window is empty, inverted or longer than allowed (30 days, and one
    /// hour for a proof a Server sends), or such a proof has an all-zero rotation id.
    Invalid,
    /// The proof is past `not_after`.
    Expired,
    /// The proof is issued more than 300 seconds after `now`.
    NotYetValid,
    /// The signature does not verify for the old key and canonical bytes.
    BadSignature,
    /// The wire form is not exactly 192 bytes.
    BadLength,
    /// A key field does not decode to an Ed25519 public key.
    BadKey,
    /// The new key, or the audience, repeats the old key or each other.
    SameKey,
    /// The proof is addressed to another contact.
    WrongAudience,
    /// The proof was signed by a key other than the one the caller trusts.
    WrongOld,
}

impl fmt::Display for RotationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid key rotation proof",
            Self::Expired => "key rotation proof has expired",
            Self::NotYetValid => "key rotation proof is not yet valid",
            Self::BadSignature => "key rotation proof signature is invalid",
            Self::BadLength => "key rotation proof has an invalid length",
            Self::BadKey => "key rotation proof carries an invalid key",
            Self::SameKey => "key rotation proof names the old key as the new key",
            Self::WrongAudience => "key rotation proof is addressed to another key",
            Self::WrongOld => "key rotation proof was not issued by the trusted key",
        })
    }
}

impl std::error::Error for RotationError {}

/// A signed statement by `old` that `new` may serve its contacts until
/// `not_after`, bound to the single `audience` contact.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyRotationProof {
    rotation_id: [u8; 16],
    old: PeerKey,
    new: PeerKey,
    audience: PeerKey,
    issued_at: u64,
    not_after: u64,
    signature: Signature,
}

impl fmt::Debug for KeyRotationProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyRotationProof")
            .field("issued_at", &self.issued_at)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Creates a proof that this identity authorises `new` for `audience`
    /// until `not_after` (Unix seconds).
    pub fn rotate_to(
        &self,
        new: &PeerKey,
        audience: &PeerKey,
        rotation_id: [u8; 16],
        issued_at: u64,
        not_after: u64,
    ) -> Result<KeyRotationProof, RotationError> {
        let old = PeerKey::of(self);
        if old == *new || old == *audience || *new == *audience {
            return Err(RotationError::SameKey);
        }
        if not_after <= issued_at || not_after - issued_at > MAX_VALIDITY_SECONDS {
            return Err(RotationError::Invalid);
        }
        let mut proof = KeyRotationProof {
            rotation_id,
            old,
            new: *new,
            audience: *audience,
            issued_at,
            not_after,
            signature: Signature::from_bytes([0; 64]),
        };
        proof.signature = self.sign(Domain::Rotation, &proof.signed_bytes());
        Ok(proof)
    }
}

impl KeyRotationProof {
    /// The caller-supplied identifier that correlates the rotation.
    pub fn rotation_id(&self) -> [u8; 16] {
        self.rotation_id
    }

    /// The key that signed the proof.
    pub fn old(&self) -> PeerKey {
        self.old
    }

    /// The replacement key.
    #[allow(clippy::new_ret_no_self, clippy::wrong_self_convention)]
    pub fn new(&self) -> PeerKey {
        self.new
    }

    /// The one contact this proof is addressed to.
    pub fn audience(&self) -> PeerKey {
        self.audience
    }

    /// The Unix second from which the proof is valid.
    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }

    /// The last Unix second at which the proof is valid.
    pub fn not_after(&self) -> u64 {
        self.not_after
    }

    /// The signature over the canonical bytes.
    pub fn signature(&self) -> Signature {
        self.signature
    }

    /// Checks the signature, that the signer is `trusted_old` (the key the caller
    /// already trusts for this contact: the proof's own `old` field proves nothing
    /// by itself, any key can sign a proof), the audience `me` and the validity
    /// window against the caller's clock `now`; never reads the system clock.
    pub fn verify(
        &self,
        now: u64,
        trusted_old: &PeerKey,
        me: &PeerKey,
    ) -> Result<(), RotationError> {
        if !self
            .old
            .verify(Domain::Rotation, &self.signed_bytes(), &self.signature)
        {
            return Err(RotationError::BadSignature);
        }
        if self.old != *trusted_old {
            return Err(RotationError::WrongOld);
        }
        if self.audience != *me {
            return Err(RotationError::WrongAudience);
        }
        if self.not_after <= self.issued_at
            || self.not_after - self.issued_at > MAX_VALIDITY_SECONDS
        {
            return Err(RotationError::Invalid);
        }
        if self.issued_at > now.saturating_add(CLOCK_SKEW_SECONDS) {
            return Err(RotationError::NotYetValid);
        }
        if now > self.not_after {
            return Err(RotationError::Expired);
        }
        Ok(())
    }

    /// The fixed 192-byte wire form: id, old, new, audience, issued_at,
    /// not_after and signature, all big-endian for the integers.
    pub fn to_bytes(&self) -> [u8; 192] {
        let mut out = [0u8; WIRE_BYTES];
        out[..SIGNED_BYTES].copy_from_slice(&self.signed_bytes());
        out[SIGNATURE_OFFSET..].copy_from_slice(self.signature.as_bytes());
        out
    }

    /// Decodes the fixed 192-byte wire form. Neither the signature, the signer
    /// nor the audience is checked here; call [`KeyRotationProof::verify`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RotationError> {
        if bytes.len() != WIRE_BYTES {
            return Err(RotationError::BadLength);
        }
        let mut rotation_id = [0u8; 16];
        rotation_id.copy_from_slice(&bytes[..OLD_OFFSET]);
        let old = read_key(&bytes[OLD_OFFSET..NEW_OFFSET])?;
        let new = read_key(&bytes[NEW_OFFSET..AUDIENCE_OFFSET])?;
        let audience = read_key(&bytes[AUDIENCE_OFFSET..ISSUED_OFFSET])?;
        let issued_at = read_u64(&bytes[ISSUED_OFFSET..NOT_AFTER_OFFSET]);
        let not_after = read_u64(&bytes[NOT_AFTER_OFFSET..SIGNATURE_OFFSET]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[SIGNATURE_OFFSET..]);
        Ok(Self {
            rotation_id,
            old,
            new,
            audience,
            issued_at,
            not_after,
            signature: Signature::from_bytes(signature),
        })
    }

    fn signed_bytes(&self) -> [u8; SIGNED_BYTES] {
        let mut out = [0u8; SIGNED_BYTES];
        out[..OLD_OFFSET].copy_from_slice(&self.rotation_id);
        out[OLD_OFFSET..NEW_OFFSET].copy_from_slice(self.old.as_bytes());
        out[NEW_OFFSET..AUDIENCE_OFFSET].copy_from_slice(self.new.as_bytes());
        out[AUDIENCE_OFFSET..ISSUED_OFFSET].copy_from_slice(self.audience.as_bytes());
        out[ISSUED_OFFSET..NOT_AFTER_OFFSET].copy_from_slice(&self.issued_at.to_be_bytes());
        out[NOT_AFTER_OFFSET..SIGNATURE_OFFSET].copy_from_slice(&self.not_after.to_be_bytes());
        out
    }
}

fn read_key(bytes: &[u8]) -> Result<PeerKey, RotationError> {
    let mut key = [0u8; 32];
    key.copy_from_slice(bytes);
    PeerKey::from_bytes(key).map_err(|_| RotationError::BadKey)
}

fn read_u64(bytes: &[u8]) -> u64 {
    let mut value = [0u8; 8];
    value.copy_from_slice(bytes);
    u64::from_be_bytes(value)
}
