//! Sign and verify tests: domain separation, boundaries, tampering and
//! deterministic signatures.

use crate::identity::{Identity, PeerKey};
use crate::{Domain, Signature};

const DOMAINS: [Domain; 4] = [
    Domain::Control,
    Domain::Rotation,
    Domain::ShareCard,
    Domain::SessionProof,
];

#[test]
fn signature_bytes_round_trip() {
    let bytes = [0x3Cu8; 64];
    let signature = Signature::from_bytes(bytes);
    assert_eq!(*signature.as_bytes(), bytes);
}

#[test]
fn sign_and_verify_round_trip_for_every_domain() {
    let identity = Identity::from_seed([0x11; 32]);
    let key = PeerKey::of(&identity);
    let message = b"shaar flex signing test";
    for domain in DOMAINS {
        let signature = identity.sign(domain, message);
        assert!(key.verify(domain, message, &signature));
    }
}

#[test]
fn a_signature_from_one_domain_never_verifies_under_another() {
    let identity = Identity::from_seed([0x11; 32]);
    let key = PeerKey::of(&identity);
    let message = b"same bytes, four domains";
    for signer in DOMAINS {
        let signature = identity.sign(signer, message);
        for verifier in DOMAINS {
            assert_eq!(
                key.verify(verifier, message, &signature),
                signer == verifier,
                "signer {signer:?}, verifier {verifier:?}"
            );
        }
    }
}

#[test]
fn flipped_message_signature_or_key_fails() {
    let identity = Identity::from_seed([0x11; 32]);
    let key = PeerKey::of(&identity);
    let other_key = PeerKey::of(&Identity::from_seed([0x22; 32]));
    let message = b"flip test";
    let signature = identity.sign(Domain::Control, message);

    let mut modified = *message;
    modified[0] ^= 0x01;
    assert!(!key.verify(Domain::Control, &modified, &signature));

    let mut bytes = *signature.as_bytes();
    bytes[0] ^= 0x01;
    let flipped = Signature::from_bytes(bytes);
    assert!(!key.verify(Domain::Control, message, &flipped));
    assert!(key.verify(Domain::Control, message, &signature));

    assert!(!other_key.verify(Domain::Control, message, &signature));
}

#[test]
fn empty_and_long_messages_round_trip() {
    let identity = Identity::from_seed([0x11; 32]);
    let key = PeerKey::of(&identity);

    let empty = identity.sign(Domain::SessionProof, b"");
    assert!(key.verify(Domain::SessionProof, b"", &empty));

    let long = [0xA5u8; 4096];
    let long_signature = identity.sign(Domain::ShareCard, &long);
    assert!(key.verify(Domain::ShareCard, &long, &long_signature));
    assert!(!key.verify(Domain::ShareCard, &long[..4095], &long_signature));
}

#[test]
fn signing_is_deterministic() {
    let identity = Identity::from_seed([0x11; 32]);
    let message = b"deterministic ed25519";
    let first = identity.sign(Domain::Rotation, message);
    let second = identity.sign(Domain::Rotation, message);
    // RFC 8032 Ed25519 signs with a deterministic nonce; iroh-base signs
    // through ed25519-dalek's SigningKey::sign, so equal inputs give equal bytes.
    assert_eq!(first, second);
    assert_eq!(first.as_bytes(), second.as_bytes());
}

#[test]
fn domain_encoding_has_no_boundary_collision() {
    // Encoding is `len(tag) || tag || message`. Two pairs encode to equal
    // bytes only if the length byte and the full tag are equal, which means
    // the domain is equal; a shorter message under another domain cannot
    // absorb bytes of a longer message (for example b"b" under Rotation vs
    // b"ab" under Control), so the encoding is unambiguous without a
    // terminator or escaping.
    let identity = Identity::from_seed([0x11; 32]);
    let key = PeerKey::of(&identity);
    let signature = identity.sign(Domain::Control, b"ab");
    assert!(!key.verify(Domain::Rotation, b"b", &signature));
    assert!(key.verify(Domain::Control, b"ab", &signature));
}
