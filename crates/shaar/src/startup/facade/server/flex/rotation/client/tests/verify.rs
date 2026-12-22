//! The checks of a received proof: hand-made hostile proofs that each differ from a
//! valid one in one thing, the exact edges of the time window, and redaction.

use super::super::{VerifiedRotation, verify_offer};
use super::{cl_identity, cl_key};
use crate::identity::{Identity, PeerKey};
use crate::{Domain, RotationError, RotationFailure, RotationNotice, SdkError};

const NOW: u64 = 1_800_000_000;
const HOUR: u64 = 60 * 60;
const OLD: u8 = 1;
const TARGET: u8 = 2;
const OWN: u8 = 3;
const OTHER: u8 = 4;

#[derive(Clone, Copy)]
struct Fields {
    id: [u8; 16],
    old: PeerKey,
    new: PeerKey,
    audience: PeerKey,
    issued_at: u64,
    not_after: u64,
}

fn valid() -> Fields {
    Fields {
        id: [7; 16],
        old: cl_key(OLD),
        new: cl_key(TARGET),
        audience: cl_key(OWN),
        issued_at: NOW,
        not_after: NOW + 300,
    }
}

/// The 192 wire bytes of `fields`, signed by `signer` under `domain`; unlike
/// `rotate_to` it refuses nothing.
fn wire(fields: Fields, signer: &Identity, domain: Domain) -> [u8; 192] {
    let mut out = [0_u8; 192];
    out[..16].copy_from_slice(&fields.id);
    out[16..48].copy_from_slice(fields.old.as_bytes());
    out[48..80].copy_from_slice(fields.new.as_bytes());
    out[80..112].copy_from_slice(fields.audience.as_bytes());
    out[112..120].copy_from_slice(&fields.issued_at.to_be_bytes());
    out[120..128].copy_from_slice(&fields.not_after.to_be_bytes());
    let signature = signer.sign(domain, &out[..128]);
    out[128..].copy_from_slice(signature.as_bytes());
    out
}

fn signed(fields: Fields) -> [u8; 192] {
    wire(fields, &cl_identity(OLD), Domain::Rotation)
}

fn check(bytes: &[u8], now: u64) -> Result<VerifiedRotation, RotationError> {
    verify_offer(bytes, now, &cl_key(OLD), &cl_key(OWN))
}

#[test]
fn a_valid_proof_gives_the_offer_it_states() {
    let rotation = check(&signed(valid()), NOW).expect("a valid proof");
    assert_eq!(rotation.rotation_id(), [7; 16]);
    assert_eq!(rotation.old(), cl_key(OLD));
    assert_eq!(rotation.target(), cl_key(TARGET));
    assert_eq!(rotation.not_after(), NOW + 300);
}

#[test]
fn each_hostile_proof_is_refused_by_its_own_check() {
    let good = signed(valid());
    let longer = [good.as_slice(), &[0]].concat();
    // y = 2 is no curve point; decoding fails before the signature is looked at.
    let mut no_point = good;
    no_point[48..80].fill(0);
    no_point[48] = 2;
    let mut altered = good;
    altered[128] ^= 1;
    let foreign = wire(
        Fields {
            old: cl_key(OTHER),
            ..valid()
        },
        &cl_identity(OTHER),
        Domain::Rotation,
    );
    let cases: [(&str, Vec<u8>, RotationError); 12] = [
        (
            "one byte short",
            good[..191].to_vec(),
            RotationError::BadLength,
        ),
        ("one byte long", longer, RotationError::BadLength),
        (
            "target is no key",
            no_point.to_vec(),
            RotationError::BadKey,
        ),
        (
            "issued by another key",
            foreign.to_vec(),
            RotationError::WrongOld,
        ),
        (
            "for another contact",
            signed(Fields {
                audience: cl_key(OTHER),
                ..valid()
            })
            .to_vec(),
            RotationError::WrongAudience,
        ),
        (
            "zero rotation id",
            signed(Fields {
                id: [0; 16],
                ..valid()
            })
            .to_vec(),
            RotationError::Invalid,
        ),
        (
            "target is the old key",
            signed(Fields {
                new: cl_key(OLD),
                ..valid()
            })
            .to_vec(),
            RotationError::SameKey,
        ),
        (
            "target is the own key",
            signed(Fields {
                new: cl_key(OWN),
                ..valid()
            })
            .to_vec(),
            RotationError::SameKey,
        ),
        (
            "empty window",
            signed(Fields {
                not_after: NOW,
                ..valid()
            })
            .to_vec(),
            RotationError::Invalid,
        ),
        (
            "valid for one second over an hour",
            signed(Fields {
                not_after: NOW + HOUR + 1,
                ..valid()
            })
            .to_vec(),
            RotationError::Invalid,
        ),
        (
            "signed under another domain",
            wire(valid(), &cl_identity(OLD), Domain::Control).to_vec(),
            RotationError::BadSignature,
        ),
        (
            "altered signature",
            altered.to_vec(),
            RotationError::BadSignature,
        ),
    ];
    for (name, bytes, expected) in cases {
        assert_eq!(check(&bytes, NOW), Err(expected), "{name}");
    }
}

#[test]
fn the_time_window_and_the_longest_validity_hold_exactly_at_their_edges() {
    let proof = signed(valid());
    assert!(check(&proof, NOW - 300).is_ok(), "the whole skew");
    assert_eq!(check(&proof, NOW - 301), Err(RotationError::NotYetValid));
    assert!(check(&proof, NOW + 300).is_ok(), "the last second");
    assert_eq!(check(&proof, NOW + 301), Err(RotationError::Expired));
    let hour = signed(Fields {
        not_after: NOW + HOUR,
        ..valid()
    });
    assert_eq!(
        check(&hour, NOW).map(|rotation| rotation.not_after()),
        Ok(NOW + HOUR)
    );
}

#[test]
fn offers_and_failures_print_no_key_id_or_signature() {
    let rotation = check(&signed(valid()), NOW).expect("a valid proof");
    assert_eq!(
        format!("{rotation:?}"),
        "VerifiedRotation { not_after: 1800000300, .. }"
    );
    assert_eq!(
        format!("{:?}", RotationNotice::Offered(rotation)),
        "Offered(VerifiedRotation { not_after: 1800000300, .. })"
    );
    let error = SdkError::from(RotationFailure::Proof(RotationError::WrongOld));
    assert_eq!(
        error.to_string(),
        "rotation: key rotation proof was not issued by the trusted key"
    );
    assert_eq!(format!("{error:?}"), "Rotation(Proof(WrongOld))");
    assert_eq!(
        SdkError::from(RotationFailure::Stale).to_string(),
        "rotation: the rotation offer is no longer current"
    );
}
