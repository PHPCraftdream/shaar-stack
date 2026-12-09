//! The portable text form of a key (leaf KEY-1): base58 of one version byte, one kind byte, the
//! 32-byte seed and a four-byte checksum, so that a key can be copied to another device by hand.
//! The kind byte tells an identity key from an address key; the two kinds are NOT
//! interchangeable. A typo or a cut-off copy is refused before anything is written. Every buffer
//! that holds the seed is zeroized on drop; the encoder and decoder run on fixed buffers.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::identity::IdentityError;

/// The text format version. Version 1 carried no kind byte and is refused: identity and
/// address-key texts are now told apart, so old texts must not import.
const VERSION: u8 = 2;
const CHECKSUM_DOMAIN: &[u8] = b"shaar-key-checksum/2";
const CHECKSUM_LEN: usize = 4;
/// Which of the two key kinds a text carries; inside the checksummed body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::identity) enum KeyKind {
    Identity = 1,
    Address = 2,
}
impl KeyKind {
    pub(in crate::identity) fn byte(self) -> u8 {
        self as u8
    }
    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            b if b == Self::Identity as u8 => Some(Self::Identity),
            b if b == Self::Address as u8 => Some(Self::Address),
            _ => None,
        }
    }
}
/// The version byte, the kind byte and the seed, which the checksum covers.
const BODY_LEN: usize = 1 + 1 + 32;
const PAYLOAD_LEN: usize = BODY_LEN + CHECKSUM_LEN;
/// Base58 of 38 bytes takes at most 52 characters; a longer text cannot be a key.
const MAX_TEXT: usize = 64;

fn checksum(body: &[u8]) -> [u8; CHECKSUM_LEN] {
    let digest = Sha256::new()
        .chain_update(CHECKSUM_DOMAIN)
        .chain_update(body)
        .finalize();
    let mut sum = [0_u8; CHECKSUM_LEN];
    sum.copy_from_slice(&digest[..CHECKSUM_LEN]);
    sum
}

/// The text form of `seed` as the key kind `kind`.
pub(in crate::identity) fn encode(
    seed: &[u8; 32],
    kind: KeyKind,
) -> Result<Zeroizing<String>, IdentityError> {
    let mut payload = Zeroizing::new([0_u8; PAYLOAD_LEN]);
    payload[0] = VERSION;
    payload[1] = kind.byte();
    payload[2..BODY_LEN].copy_from_slice(seed);
    let sum = checksum(&payload[..BODY_LEN]);
    payload[BODY_LEN..].copy_from_slice(&sum);
    let mut buffer = Zeroizing::new([0_u8; MAX_TEXT]);
    let length = bs58::encode(&payload[..])
        .onto(&mut buffer[..])
        .map_err(|_| IdentityError::InvalidKeyText)?;
    let text = std::str::from_utf8(&buffer[..length]).map_err(|_| IdentityError::InvalidKeyText)?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// The seed that `text` carries as the key kind `expected`; surrounding white space is ignored.
/// The checksum is validated BEFORE the kind, so a tampered kind byte with a stale checksum is
/// named a checksum error.
pub(in crate::identity) fn decode(
    text: &str,
    expected: KeyKind,
) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
    let text = text.trim();
    if text.is_empty() || text.len() > MAX_TEXT {
        return Err(IdentityError::InvalidKeyText);
    }
    let mut payload = Zeroizing::new([0_u8; PAYLOAD_LEN]);
    let length = bs58::decode(text)
        .onto(&mut payload[..])
        .map_err(|_| IdentityError::InvalidKeyText)?;
    if length != PAYLOAD_LEN || payload[0] != VERSION {
        return Err(IdentityError::InvalidKeyText);
    }
    if checksum(&payload[..BODY_LEN])[..] != payload[BODY_LEN..] {
        return Err(IdentityError::KeyChecksum);
    }
    let kind = KeyKind::from_byte(payload[1]).ok_or(IdentityError::InvalidKeyText)?;
    if kind != expected {
        return Err(IdentityError::KeyKindMismatch);
    }
    let mut seed = Zeroizing::new([0_u8; 32]);
    seed.copy_from_slice(&payload[2..BODY_LEN]);
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [
        7, 1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        26, 27, 28, 29, 30, 31, 255,
    ];

    /// A text whose payload is `bytes`, with the checksum of its body when `sum` is true.
    fn text_of(mut bytes: Vec<u8>, sum: bool) -> String {
        if sum {
            let body = bytes.clone();
            bytes.extend_from_slice(&checksum(&body));
        }
        bs58::encode(bytes).into_string()
    }

    /// A valid version-2 payload for `kind`, built the way `encode` builds it.
    fn payload_of(kind: KeyKind) -> Vec<u8> {
        let mut body = vec![VERSION, kind.byte()];
        body.extend_from_slice(&SEED);
        let mut bytes = body.clone();
        bytes.extend_from_slice(&checksum(&body));
        bytes
    }

    #[test]
    fn a_seed_survives_the_text_form() {
        for kind in [KeyKind::Identity, KeyKind::Address] {
            let text = encode(&SEED, kind).unwrap();
            assert!((40..=MAX_TEXT).contains(&text.len()), "{}", text.len());
            assert!(
                text.chars()
                    .all(|c| c.is_ascii_alphanumeric() && !"0OIl".contains(c)),
                "only base58 characters"
            );
            assert_eq!(*decode(&text, kind).unwrap(), SEED);
        }
    }

    #[test]
    fn the_two_kinds_are_different_texts_of_the_same_seed() {
        let identity = encode(&SEED, KeyKind::Identity).unwrap();
        let address = encode(&SEED, KeyKind::Address).unwrap();
        assert_ne!(*identity, *address);
        assert_eq!(
            *decode(&identity, KeyKind::Identity).unwrap(),
            *decode(&address, KeyKind::Address).unwrap()
        );
    }

    #[test]
    fn a_text_of_the_wrong_kind_is_a_typed_kind_mismatch_without_echo() {
        let identity = encode(&SEED, KeyKind::Identity).unwrap();
        let address = encode(&SEED, KeyKind::Address).unwrap();
        let error = decode(&identity, KeyKind::Address).unwrap_err();
        assert!(matches!(error, IdentityError::KeyKindMismatch), "{error:?}");
        assert!(!error.to_string().contains(&identity[..8]));
        let error = decode(&address, KeyKind::Identity).unwrap_err();
        assert!(matches!(error, IdentityError::KeyKindMismatch), "{error:?}");
        assert!(!error.to_string().contains(&address[..8]));
    }

    #[test]
    fn two_different_seeds_have_different_texts_and_the_same_seed_the_same_text() {
        let other = [9_u8; 32];
        assert_ne!(
            *encode(&SEED, KeyKind::Identity).unwrap(),
            *encode(&other, KeyKind::Identity).unwrap()
        );
        assert_eq!(
            *encode(&SEED, KeyKind::Identity).unwrap(),
            *encode(&SEED, KeyKind::Identity).unwrap()
        );
        assert_eq!(
            *decode(
                &encode(&[0_u8; 32], KeyKind::Identity).unwrap(),
                KeyKind::Identity
            )
            .unwrap(),
            [0_u8; 32]
        );
    }

    #[test]
    fn white_space_around_the_text_is_ignored() {
        let text = encode(&SEED, KeyKind::Identity).unwrap();
        assert_eq!(
            *decode(&format!("  {}\r\n", *text), KeyKind::Identity).unwrap(),
            SEED
        );
    }

    #[test]
    fn a_changed_checksum_is_named_a_checksum_error() {
        let bytes = payload_of(KeyKind::Identity);
        for index in BODY_LEN..PAYLOAD_LEN {
            let mut broken = bytes.clone();
            broken[index] ^= 0x40;
            let text = bs58::encode(broken).into_string();
            assert!(
                matches!(
                    decode(&text, KeyKind::Identity),
                    Err(IdentityError::KeyChecksum)
                ),
                "{index}"
            );
        }
        let mut broken_seed = bytes.clone();
        broken_seed[6] ^= 1;
        let text = bs58::encode(broken_seed).into_string();
        assert!(matches!(
            decode(&text, KeyKind::Identity),
            Err(IdentityError::KeyChecksum)
        ));
    }

    #[test]
    fn a_tampered_kind_byte_with_a_stale_checksum_is_a_checksum_error() {
        let mut bytes = payload_of(KeyKind::Identity);
        bytes[1] = KeyKind::Address.byte();
        let text = bs58::encode(bytes).into_string();
        assert!(matches!(
            decode(&text, KeyKind::Identity),
            Err(IdentityError::KeyChecksum)
        ));
        assert!(matches!(
            decode(&text, KeyKind::Address),
            Err(IdentityError::KeyChecksum)
        ));
    }

    #[test]
    fn a_wrong_version_length_or_kind_byte_is_not_a_key_text() {
        let bytes = payload_of(KeyKind::Identity);
        let mut old_version = bytes.clone();
        old_version[0] = VERSION - 1;
        assert!(matches!(
            decode(
                &text_of(old_version[..BODY_LEN].to_vec(), true),
                KeyKind::Identity
            ),
            Err(IdentityError::InvalidKeyText)
        ));
        let mut short = vec![VERSION, KeyKind::Identity.byte()];
        short.extend_from_slice(&SEED[..31]);
        assert!(matches!(
            decode(&text_of(short, true), KeyKind::Identity),
            Err(IdentityError::InvalidKeyText)
        ));
        let mut long = bytes.clone();
        long.push(0);
        assert!(matches!(
            decode(&text_of(long, true), KeyKind::Identity),
            Err(IdentityError::InvalidKeyText)
        ));
        let mut unknown_kind = bytes.clone();
        unknown_kind[1] = 9;
        let body = unknown_kind[..BODY_LEN].to_vec();
        let mut with_sum = body.clone();
        with_sum.extend_from_slice(&checksum(&body));
        assert!(matches!(
            decode(&bs58::encode(with_sum).into_string(), KeyKind::Identity),
            Err(IdentityError::InvalidKeyText)
        ));
    }

    #[test]
    fn text_that_is_not_base58_or_is_too_long_or_cut_is_refused() {
        let text = encode(&SEED, KeyKind::Identity).unwrap();
        let cut = text[..text.len() - 3].to_owned();
        let long = "z".repeat(MAX_TEXT + 1);
        let accents = "é".repeat(20);
        for bad in [
            "",
            "   ",
            "1",
            "0OIl",
            "not a key",
            "+/==",
            cut.as_str(),
            long.as_str(),
            accents.as_str(),
        ] {
            assert!(decode(bad, KeyKind::Identity).is_err(), "{bad:?}");
        }
        assert!(matches!(
            decode(&"z".repeat(MAX_TEXT), KeyKind::Identity),
            Err(IdentityError::InvalidKeyText)
        ));
    }

    /// A version-1 text: version byte 1, the bare seed and a four-byte checksum over
    /// `version | seed`, computed under the old checksum domain.
    fn version_1_text() -> String {
        const OLD_VERSION: u8 = 1;
        let mut body = vec![OLD_VERSION];
        body.extend_from_slice(&SEED);
        let digest = Sha256::new()
            .chain_update(b"shaar-key-checksum/1")
            .chain_update(&body)
            .finalize();
        let mut bytes = body;
        bytes.extend_from_slice(&digest[..CHECKSUM_LEN]);
        bs58::encode(bytes).into_string()
    }

    /// The old 37-byte version-1 layout is refused outright: it carries no kind byte, so it
    /// cannot say which kind it is, and its length cannot be a version-2 payload.
    #[test]
    fn an_old_version_1_text_without_a_kind_byte_is_not_a_key_text() {
        let text = version_1_text();
        // The old layout is 37 bytes of payload (version | seed | checksum); assert the
        // decoded byte length, not the base58 character count.
        let decoded = bs58::decode(&text).into_vec().unwrap();
        assert_eq!(decoded.len(), 37);
        for kind in [KeyKind::Identity, KeyKind::Address] {
            let error = decode(&text, kind).unwrap_err();
            assert!(matches!(error, IdentityError::InvalidKeyText), "{error:?}");
            assert!(!error.to_string().contains(&text[..8]));
        }
    }

    /// Texts derived outside this module (SHA-256 under the domain `shaar-key-checksum/2`, then
    /// Bitcoin-alphabet base58) pin the exact wire form of each kind.
    #[test]
    fn the_text_of_each_kind_matches_a_known_answer() {
        let identity = "JCFyQWbqVroAqjxtEL684iNHsvA5mAHvBNQz9eu4jAyGkLahQ8T";
        let address = "JECiak3sMHUPyZYb8ui822y4o2moQs8ny1V6PoaxipyfEywDyjS";
        assert_eq!(*encode(&SEED, KeyKind::Identity).unwrap(), identity);
        assert_eq!(*encode(&SEED, KeyKind::Address).unwrap(), address);
        assert_eq!(*decode(identity, KeyKind::Identity).unwrap(), SEED);
        assert_eq!(*decode(address, KeyKind::Address).unwrap(), SEED);
    }

    #[test]
    fn one_extra_byte_and_each_excluded_character_are_refused() {
        let mut bytes = payload_of(KeyKind::Identity);
        bytes.push(0);
        assert!(matches!(
            decode(&bs58::encode(bytes).into_string(), KeyKind::Identity),
            Err(IdentityError::InvalidKeyText)
        ));
        let valid = encode(&SEED, KeyKind::Identity).unwrap();
        for excluded in ['0', 'O', 'I', 'l'] {
            let text = format!("{excluded}{}", &valid[1..]);
            assert!(
                matches!(
                    decode(&text, KeyKind::Identity),
                    Err(IdentityError::InvalidKeyText)
                ),
                "{excluded}"
            );
        }
    }

    #[test]
    fn an_error_does_not_carry_the_text() {
        let text = encode(&SEED, KeyKind::Identity).unwrap();
        let mut flipped = text.to_string();
        flipped.replace_range(10..11, if &text[10..11] == "2" { "3" } else { "2" });
        let error = decode(&flipped, KeyKind::Identity).unwrap_err().to_string();
        assert!(!error.contains(&flipped[..8]), "{error}");
    }
}
