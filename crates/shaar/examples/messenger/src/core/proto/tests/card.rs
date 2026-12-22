use crate::core::DisplayName;
use crate::core::proto::{CARD_BYTES, Frame, Hello, IdentityCard, ProtocolError};
use shaar::identity::Identity;
use shaar::{Domain, PeerKey};

fn test_identity(tag: u8) -> Identity {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"pWir");
    seed[4] = tag;
    Identity::from_seed(seed)
}

#[test]
fn identity_card_signs_its_claim_and_rejects_tampering() {
    let identity = test_identity(7);
    let receiver_identity = test_identity(8);
    let unrelated = test_identity(9);
    let key = PeerKey::of(&identity);
    let receiver = PeerKey::of(&receiver_identity);
    let unrelated_key = PeerKey::of(&unrelated);
    let card = IdentityCard::new(&identity, receiver);
    assert_eq!(card.key(), key);
    assert!(
        card.verify(receiver),
        "a card verifies only for its bound receiver"
    );
    assert!(!card.verify(unrelated_key));
    assert!(!card.verify(key));
    let bytes = card.to_bytes();
    assert_eq!(bytes.len(), CARD_BYTES);
    assert_eq!(&bytes[..32], &key.as_bytes()[..]);
    assert_eq!(&bytes[32..], &card.signature().as_bytes()[..]);
    assert_eq!(
        IdentityCard::from_bytes(&bytes).expect("card parses"),
        card
    );

    let wrong_key = IdentityCard::from_claim(receiver, card.signature());
    assert!(
        !wrong_key.verify(receiver),
        "a card does not verify with another claimed sender key"
    );
    let mut tampered_bytes = bytes;
    tampered_bytes[32] ^= 0x01;
    let tampered = IdentityCard::from_bytes(&tampered_bytes)
        .expect("a tampered signature still parses as a claim");
    assert!(!tampered.verify(receiver));
    let mut bad_key_bytes = [0u8; CARD_BYTES];
    bad_key_bytes[0] = 2;
    assert_eq!(
        IdentityCard::from_bytes(&bad_key_bytes),
        Err(ProtocolError::InvalidKey)
    );

    let frame = Frame::Hello(Hello::new(DisplayName::new("Ada").expect("name"), card));
    let encoded = frame.encode().expect("hello encodes");
    let decoded = Frame::decode(&encoded)
        .expect("hello decodes")
        .expect("known frame");
    assert_eq!(decoded, frame);
    let Frame::Hello(decoded_hello) = decoded else {
        panic!("expected a Hello frame");
    };
    assert!(decoded_hello.card().verify(receiver));
    assert!(!decoded_hello.card().verify(unrelated_key));
    assert_eq!(decoded_hello.card().key(), key);
}

#[test]
fn card_signature_binds_sender_and_receiver_and_refuses_forwarding() {
    let a = test_identity(10);
    let m = test_identity(11);
    let b = test_identity(12);
    let key_a = PeerKey::of(&a);
    let key_m = PeerKey::of(&m);
    let key_b = PeerKey::of(&b);
    let card_for_m = IdentityCard::new(&a, key_m);
    let mut signed = [0u8; 64];
    signed[..32].copy_from_slice(key_a.as_bytes());
    signed[32..].copy_from_slice(key_m.as_bytes());
    assert_eq!(card_for_m.signature(), a.sign(Domain::ShareCard, &signed));
    assert!(card_for_m.verify(key_m));
    assert!(
        !card_for_m.verify(key_b),
        "A's card issued for M must be refused by B"
    );
    assert!(!card_for_m.verify(key_a));
    let card_for_b = IdentityCard::new(&a, key_b);
    assert!(card_for_b.verify(key_b));
    assert!(!card_for_b.verify(key_m));
}
