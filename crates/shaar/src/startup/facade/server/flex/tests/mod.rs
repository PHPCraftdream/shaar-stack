//! Rotation proof tests: creation bounds, time window, wire form, audience
//! binding, tampering and error text; Server control lifecycle tests.

mod control;
mod crypto;
mod live_keys;
mod pause;
mod pause_composed;
mod pause_fixture;

use crate::identity::{Identity, PeerKey};
use crate::{Domain, KeyRotationProof, RotationError};

const ISSUED_AT: u64 = 1_700_000_000;
const THIRTY_DAYS: u64 = 30 * 24 * 60 * 60;
const NOT_AFTER: u64 = ISSUED_AT + THIRTY_DAYS;
const ROTATION_ID: [u8; 16] = [0x5A; 16];
const AUDIENCE_SEED: u8 = 0x33;

const OLD_OFFSET: usize = 16;
const NEW_OFFSET: usize = 48;
const AUDIENCE_OFFSET: usize = 80;
const ISSUED_OFFSET: usize = 112;
const NOT_AFTER_OFFSET: usize = 120;
const SIGNATURE_OFFSET: usize = 128;
const WIRE_BYTES: usize = 192;
const SIGNED_BYTES: usize = 128;

fn old_identity() -> Identity {
    Identity::from_seed([0x11; 32])
}

fn old_key() -> PeerKey {
    PeerKey::of(&old_identity())
}

fn new_key() -> PeerKey {
    PeerKey::of(&Identity::from_seed([0x22; 32]))
}

fn contact_key(seed: u8) -> PeerKey {
    PeerKey::of(&Identity::from_seed([seed; 32]))
}

fn proof() -> KeyRotationProof {
    old_identity()
        .rotate_to(
            &new_key(),
            &contact_key(AUDIENCE_SEED),
            ROTATION_ID,
            ISSUED_AT,
            NOT_AFTER,
        )
        .expect("fixture rotation proof")
}

#[test]
fn rotate_to_fills_the_proof_and_signs_the_canonical_body() {
    let identity = old_identity();
    let new = new_key();
    let audience = contact_key(AUDIENCE_SEED);
    let proof = proof();
    assert_eq!(proof.rotation_id(), ROTATION_ID);
    assert_eq!(proof.old(), PeerKey::of(&identity));
    assert_eq!(proof.new(), new);
    assert_eq!(proof.audience(), audience);
    assert_eq!(proof.issued_at(), ISSUED_AT);
    assert_eq!(proof.not_after(), NOT_AFTER);
    // The signature covers exactly the 128 wire bytes that precede it.
    let wire = proof.to_bytes();
    assert_eq!(wire.len(), WIRE_BYTES);
    let expected = identity.sign(Domain::Rotation, &wire[..SIGNED_BYTES]);
    assert_eq!(proof.signature(), expected);
}

#[test]
fn verify_accepts_the_proof_inside_its_window() {
    let proof = proof();
    let (old, me) = (old_key(), contact_key(AUDIENCE_SEED));
    assert_eq!(proof.verify(ISSUED_AT, &old, &me), Ok(()));
    assert_eq!(proof.verify(NOT_AFTER, &old, &me), Ok(()));
    // issued_at <= now + 300; at now = issued_at - 300 the bound is equal.
    assert_eq!(proof.verify(ISSUED_AT - 300, &old, &me), Ok(()));
}

#[test]
fn verify_refuses_times_outside_the_window() {
    let proof = proof();
    let (old, me) = (old_key(), contact_key(AUDIENCE_SEED));
    assert_eq!(
        proof.verify(ISSUED_AT - 301, &old, &me),
        Err(RotationError::NotYetValid)
    );
    assert_eq!(
        proof.verify(NOT_AFTER + 1, &old, &me),
        Err(RotationError::Expired)
    );
}

#[test]
fn a_proof_signed_by_an_untrusted_key_is_refused() {
    // Anyone can sign a well-formed proof naming the victim as the audience;
    // only the comparison with the key the caller trusts rejects it.
    let attacker = Identity::from_seed([0x99; 32]);
    let me = contact_key(AUDIENCE_SEED);
    let forged = attacker
        .rotate_to(&new_key(), &me, ROTATION_ID, ISSUED_AT, NOT_AFTER)
        .expect("a well-formed proof signed by another key");
    assert_eq!(
        forged.verify(ISSUED_AT, &old_key(), &me),
        Err(RotationError::WrongOld)
    );
    assert_eq!(
        forged.verify(ISSUED_AT, &PeerKey::of(&attacker), &me),
        Ok(())
    );
    // The genuine proof does not verify against the attacker's key either.
    assert_eq!(
        proof().verify(ISSUED_AT, &PeerKey::of(&attacker), &me),
        Err(RotationError::WrongOld)
    );
}

#[test]
fn rotate_to_refuses_bad_windows_and_repeated_keys() {
    let identity = old_identity();
    let old = PeerKey::of(&identity);
    let new = new_key();
    let audience = contact_key(AUDIENCE_SEED);
    assert_eq!(
        identity.rotate_to(&new, &audience, ROTATION_ID, ISSUED_AT, ISSUED_AT),
        Err(RotationError::Invalid)
    );
    assert_eq!(
        identity.rotate_to(&new, &audience, ROTATION_ID, ISSUED_AT, ISSUED_AT - 1),
        Err(RotationError::Invalid)
    );
    // Exactly 30 days is allowed; one second more is refused.
    assert!(
        identity
            .rotate_to(&new, &audience, ROTATION_ID, ISSUED_AT, NOT_AFTER)
            .is_ok()
    );
    assert_eq!(
        identity.rotate_to(&new, &audience, ROTATION_ID, ISSUED_AT, NOT_AFTER + 1),
        Err(RotationError::Invalid)
    );
    // The new key and the audience must each differ from the old key and
    // from each other.
    assert_eq!(
        identity.rotate_to(&old, &audience, ROTATION_ID, ISSUED_AT, NOT_AFTER),
        Err(RotationError::SameKey)
    );
    assert_eq!(
        identity.rotate_to(&new, &old, ROTATION_ID, ISSUED_AT, NOT_AFTER),
        Err(RotationError::SameKey)
    );
    assert_eq!(
        identity.rotate_to(&new, &new, ROTATION_ID, ISSUED_AT, NOT_AFTER),
        Err(RotationError::SameKey)
    );
}

#[test]
fn audience_binds_the_proof_to_one_contact() {
    let identity = old_identity();
    let new = new_key();
    let audience_a = contact_key(AUDIENCE_SEED);
    let audience_b = contact_key(0x44);
    let proof = identity
        .rotate_to(&new, &audience_a, ROTATION_ID, ISSUED_AT, NOT_AFTER)
        .expect("proof for contact A");
    assert_eq!(proof.audience(), audience_a);
    let old = PeerKey::of(&identity);
    assert_eq!(proof.verify(ISSUED_AT, &old, &audience_a), Ok(()));
    // A proof made for contact A cannot be replayed to contact B, nor to the
    // old or new key.
    assert_eq!(
        proof.verify(ISSUED_AT, &old, &audience_b),
        Err(RotationError::WrongAudience)
    );
    assert_eq!(
        proof.verify(ISSUED_AT, &old, &old),
        Err(RotationError::WrongAudience)
    );
    assert_eq!(
        proof.verify(ISSUED_AT, &old, &new),
        Err(RotationError::WrongAudience)
    );
}

#[test]
fn wire_round_trip_and_decode_does_not_verify() {
    let proof = proof();
    let wire = proof.to_bytes();
    let decoded = KeyRotationProof::from_bytes(&wire).expect("canonical wire form");
    assert_eq!(decoded, proof);
    assert_eq!(decoded.to_bytes(), wire);
    let (old, me) = (old_key(), contact_key(AUDIENCE_SEED));
    assert_eq!(decoded.verify(ISSUED_AT, &old, &me), Ok(()));
    // Decoding does not verify the signature.
    let mut tampered = wire;
    tampered[SIGNATURE_OFFSET] ^= 0x01;
    let decoded =
        KeyRotationProof::from_bytes(&tampered).expect("signature bytes are not checked on decode");
    assert_eq!(
        decoded.verify(ISSUED_AT, &old, &me),
        Err(RotationError::BadSignature)
    );
}

#[test]
fn from_bytes_refuses_wrong_lengths_and_invalid_keys() {
    let wire = proof().to_bytes();
    assert_eq!(
        KeyRotationProof::from_bytes(&wire[..WIRE_BYTES - 1]),
        Err(RotationError::BadLength)
    );
    let mut longer = [0u8; WIRE_BYTES + 1];
    longer[..WIRE_BYTES].copy_from_slice(&wire);
    assert_eq!(
        KeyRotationProof::from_bytes(&longer),
        Err(RotationError::BadLength)
    );
    // y = 2 is not the y-coordinate of any Curve25519 point, so each key
    // field rejects it as BadKey (the same fixture as PeerKey tests).
    let mut bad_old = wire;
    bad_old[OLD_OFFSET..NEW_OFFSET].fill(0);
    bad_old[OLD_OFFSET] = 2;
    assert_eq!(
        KeyRotationProof::from_bytes(&bad_old),
        Err(RotationError::BadKey)
    );
    let mut bad_new = wire;
    bad_new[NEW_OFFSET..AUDIENCE_OFFSET].fill(0);
    bad_new[NEW_OFFSET] = 2;
    assert_eq!(
        KeyRotationProof::from_bytes(&bad_new),
        Err(RotationError::BadKey)
    );
    let mut bad_audience = wire;
    bad_audience[AUDIENCE_OFFSET..ISSUED_OFFSET].fill(0);
    bad_audience[AUDIENCE_OFFSET] = 2;
    assert_eq!(
        KeyRotationProof::from_bytes(&bad_audience),
        Err(RotationError::BadKey)
    );
}

#[test]
fn flipping_any_proof_field_breaks_verification() {
    let proof = proof();
    let wire = proof.to_bytes();
    let (old, me) = (old_key(), contact_key(AUDIENCE_SEED));
    let cases = [
        ("rotation_id", 0usize, false),
        ("old", OLD_OFFSET, true),
        ("new", NEW_OFFSET, true),
        ("audience", AUDIENCE_OFFSET, true),
        ("issued_at", ISSUED_OFFSET, false),
        ("not_after", NOT_AFTER_OFFSET, false),
        ("signature", SIGNATURE_OFFSET, false),
    ];
    for (field, offset, key_field) in cases {
        let mut tampered = wire;
        tampered[offset] ^= 0x01;
        match KeyRotationProof::from_bytes(&tampered) {
            Err(RotationError::BadKey) => {
                // Flipping a bit of a compressed Edwards y-coordinate can stop
                // it decompressing to a curve point; only key fields can do so.
                assert!(key_field, "non-key field {field} became an invalid key");
            }
            Ok(decoded) => {
                assert_eq!(
                    decoded.verify(ISSUED_AT, &old, &me),
                    Err(RotationError::BadSignature),
                    "flipped field {field} must break the signature"
                );
            }
            Err(other) => panic!("field {field} decoded with unexpected error {other:?}"),
        }
    }
}

#[test]
fn a_proof_signed_under_another_domain_does_not_verify() {
    let identity = old_identity();
    let mut wire = proof().to_bytes();
    // The signature covers the 128 bytes before the signature; sign those
    // same bytes under Domain::Control instead of Domain::Rotation.
    let control_signature = identity.sign(Domain::Control, &wire[..SIGNED_BYTES]);
    wire[SIGNATURE_OFFSET..].copy_from_slice(control_signature.as_bytes());
    let forged = KeyRotationProof::from_bytes(&wire).expect("valid wire form");
    assert_eq!(
        forged.verify(ISSUED_AT, &old_key(), &contact_key(AUDIENCE_SEED)),
        Err(RotationError::BadSignature)
    );
}

#[test]
fn rotation_errors_render_fixed_text_without_key_material() {
    let cases = [
        (
            RotationError::Invalid,
            "invalid key rotation proof",
            "Invalid",
        ),
        (
            RotationError::Expired,
            "key rotation proof has expired",
            "Expired",
        ),
        (
            RotationError::NotYetValid,
            "key rotation proof is not yet valid",
            "NotYetValid",
        ),
        (
            RotationError::BadSignature,
            "key rotation proof signature is invalid",
            "BadSignature",
        ),
        (
            RotationError::BadLength,
            "key rotation proof has an invalid length",
            "BadLength",
        ),
        (
            RotationError::BadKey,
            "key rotation proof carries an invalid key",
            "BadKey",
        ),
        (
            RotationError::SameKey,
            "key rotation proof names the old key as the new key",
            "SameKey",
        ),
        (
            RotationError::WrongAudience,
            "key rotation proof is addressed to another key",
            "WrongAudience",
        ),
        (
            RotationError::WrongOld,
            "key rotation proof was not issued by the trusted key",
            "WrongOld",
        ),
    ];
    for (error, display, debug) in cases {
        assert_eq!(error.to_string(), display);
        assert_eq!(format!("{error:?}"), debug);
    }
    assert!(std::error::Error::source(&RotationError::Invalid).is_none());
}
