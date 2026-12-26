//! The public share code of a peer key: `shaar-` followed by base58 of a 38-byte payload.
//!
//! Byte 0 is the share format version 1, byte 1 is kind 3 (a public address share), bytes
//! 2..34 are the 32-byte Ed25519 public key and bytes 34..38 are the first four bytes of
//! SHA-256 of `shaar-share-checksum/1` and the first 34 bytes. The code carries only the
//! public key; no seed, address, name or token. Errors never echo the input text.

use std::fmt;

use sha2::{Digest, Sha256};

use crate::identity::PeerKey;

const PREFIX: &str = "shaar-";
const VERSION: u8 = 1;
const KIND: u8 = 3;
const CHECKSUM_DOMAIN: &[u8] = b"shaar-share-checksum/1";
const CHECKSUM_LEN: usize = 4;
const KEY_AT: usize = 2;
const KEY_LEN: usize = 32;
const BODY_LEN: usize = KEY_AT + KEY_LEN;
const PAYLOAD_LEN: usize = BODY_LEN + CHECKSUM_LEN;
/// Base58 of 38 bytes takes at most 52 characters.
const MAX_ENCODED: usize = 52;
/// A valid base58 text of at most 52 characters decodes to at most 52 bytes.
const MAX_DECODED: usize = MAX_ENCODED;

/// Why a share code was refused. Never carries or echoes the input text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ShareCodeError {
    /// The text does not start with the case-sensitive `shaar-` prefix.
    MissingPrefix,
    /// The part after the prefix is not base58 in the Bitcoin alphabet.
    InvalidBase58,
    /// The decoded payload is not 38 bytes.
    WrongLength,
    /// Byte 0 is not share format version 1.
    UnknownVersion,
    /// Byte 1 is not kind 3 (a public address share).
    WrongKind,
    /// The trailing four bytes do not match the payload checksum.
    ChecksumMismatch,
    /// The 32 key bytes are not a valid Ed25519 public key.
    NotAPublicKey,
}

impl fmt::Display for ShareCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingPrefix => "share code is missing the shaar- prefix",
            Self::InvalidBase58 => "share code is not valid base58",
            Self::WrongLength => "share code does not carry the expected payload length",
            Self::UnknownVersion => "share code has an unsupported version",
            Self::WrongKind => "share code does not carry a public address share",
            Self::ChecksumMismatch => "share code does not match its checksum",
            Self::NotAPublicKey => "share code does not carry a valid Ed25519 public key",
        })
    }
}

impl std::error::Error for ShareCodeError {}

fn checksum(body: &[u8]) -> [u8; CHECKSUM_LEN] {
    let digest = Sha256::new()
        .chain_update(CHECKSUM_DOMAIN)
        .chain_update(body)
        .finalize();
    let mut sum = [0u8; CHECKSUM_LEN];
    sum.copy_from_slice(&digest[..CHECKSUM_LEN]);
    sum
}

fn is_base58_digit(byte: u8) -> bool {
    matches!(
        byte,
        b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z'
    )
}

impl PeerKey {
    /// The portable share code of this public key: `shaar-` followed by base58 of version 1,
    /// kind 3, the 32 key bytes and their four-byte checksum. It carries only the public key.
    pub fn to_share_code(&self) -> String {
        let mut payload = [0u8; PAYLOAD_LEN];
        payload[0] = VERSION;
        payload[1] = KIND;
        payload[KEY_AT..BODY_LEN].copy_from_slice(self.as_bytes());
        let sum = checksum(&payload[..BODY_LEN]);
        payload[BODY_LEN..].copy_from_slice(&sum);
        let mut encoded = [0u8; MAX_ENCODED];
        let length = bs58::encode(&payload[..])
            .onto(&mut encoded[..])
            .expect("a 38-byte share payload fits in 52 base58 characters");
        let encoded = std::str::from_utf8(&encoded[..length]).expect("base58 is ASCII");
        let mut code = String::with_capacity(PREFIX.len() + length);
        code.push_str(PREFIX);
        code.push_str(encoded);
        code
    }

    /// Decodes a share code to its public key. Surrounding whitespace is trimmed; a missing
    /// or wrong-case prefix, invalid base58, wrong length, unknown version or kind, checksum
    /// mismatch or invalid public key is refused. Errors never echo the input text.
    pub fn from_share_code(text: &str) -> Result<Self, ShareCodeError> {
        let encoded = text
            .trim()
            .strip_prefix(PREFIX)
            .ok_or(ShareCodeError::MissingPrefix)?;
        if !encoded.bytes().all(is_base58_digit) {
            return Err(ShareCodeError::InvalidBase58);
        }
        if encoded.is_empty() || encoded.len() > MAX_ENCODED {
            return Err(ShareCodeError::WrongLength);
        }
        let mut payload = [0u8; MAX_DECODED];
        let length = bs58::decode(encoded)
            .onto(&mut payload[..])
            .map_err(|_| ShareCodeError::InvalidBase58)?;
        if length != PAYLOAD_LEN {
            return Err(ShareCodeError::WrongLength);
        }
        if payload[0] != VERSION {
            return Err(ShareCodeError::UnknownVersion);
        }
        if payload[1] != KIND {
            return Err(ShareCodeError::WrongKind);
        }
        if checksum(&payload[..BODY_LEN])[..] != payload[BODY_LEN..PAYLOAD_LEN] {
            return Err(ShareCodeError::ChecksumMismatch);
        }
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&payload[KEY_AT..BODY_LEN]);
        Self::from_bytes(key).map_err(|_| ShareCodeError::NotAPublicKey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    fn key(seed: u8) -> PeerKey {
        PeerKey::of(&Identity::from_seed([seed; 32]))
    }

    fn payload_for(key: PeerKey) -> [u8; PAYLOAD_LEN] {
        let mut payload = [0u8; PAYLOAD_LEN];
        payload[0] = VERSION;
        payload[1] = KIND;
        payload[KEY_AT..BODY_LEN].copy_from_slice(key.as_bytes());
        let sum = checksum(&payload[..BODY_LEN]);
        payload[BODY_LEN..].copy_from_slice(&sum);
        payload
    }

    // The crate builds bs58 without its `alloc` feature: the tests use fixed buffers too.
    fn code_of(payload: &[u8]) -> String {
        let mut buffer = [0u8; 64];
        let length = bs58::encode(payload)
            .onto(&mut buffer[..])
            .expect("the test payload fits in 64 characters");
        let text = std::str::from_utf8(&buffer[..length]).expect("base58 is ASCII");
        format!("{PREFIX}{text}")
    }

    fn payload_of(encoded: &str) -> Vec<u8> {
        let mut buffer = [0u8; 64];
        let length = bs58::decode(encoded)
            .onto(&mut buffer[..])
            .expect("valid base58");
        buffer[..length].to_vec()
    }

    fn rejected(text: &str) -> ShareCodeError {
        let error = PeerKey::from_share_code(text).expect_err("share code must be refused");
        if text.len() >= 8 {
            let distinctive = &text[..8];
            assert!(!error.to_string().contains(distinctive), "{error}");
            assert!(!format!("{error:?}").contains(distinctive), "{error:?}");
        }
        error
    }

    #[test]
    fn keys_survive_the_share_code_round_trip() {
        let mut codes = Vec::new();
        for seed in [0x11, 0x22, 0x33] {
            let key = key(seed);
            let code = key.to_share_code();
            let encoded = code.strip_prefix(PREFIX).expect("prefix");
            let decoded = payload_of(encoded);
            assert_eq!(decoded.len(), PAYLOAD_LEN);
            assert_eq!(decoded[0], 1);
            assert_eq!(decoded[1], 3);
            assert_eq!(&decoded[KEY_AT..BODY_LEN], &key.as_bytes()[..]);
            let digest = Sha256::new()
                .chain_update(b"shaar-share-checksum/1")
                .chain_update(&decoded[..BODY_LEN])
                .finalize();
            assert_eq!(&decoded[BODY_LEN..], &digest[..CHECKSUM_LEN]);
            assert_eq!(PeerKey::from_share_code(&code), Ok(key));
            assert_eq!(code.parse::<PeerKey>().unwrap(), key);
            assert!(format!("{code}0").parse::<PeerKey>().is_err());
            codes.push(code);
        }
        assert_ne!(codes[0], codes[1]);
        assert_ne!(codes[1], codes[2]);
        assert_ne!(codes[0], codes[2]);
    }

    #[test]
    fn surrounding_whitespace_is_trimmed_and_inner_whitespace_is_refused() {
        let key = key(0x44);
        let code = key.to_share_code();
        for text in [
            format!(" {code}"),
            format!("{code} "),
            format!("  {code}\r\n"),
            format!("\t{code}\n"),
        ] {
            assert_eq!(PeerKey::from_share_code(&text), Ok(key));
            assert_eq!(text.parse::<PeerKey>(), Ok(key));
        }
        let encoded = code.strip_prefix(PREFIX).unwrap();
        let inner = format!("{PREFIX}{} {}", &encoded[..10], &encoded[10..]);
        assert_eq!(rejected(&inner), ShareCodeError::InvalidBase58);
        assert!(inner.parse::<PeerKey>().is_err());
    }

    #[test]
    fn a_missing_or_wrong_case_prefix_is_refused() {
        let code = key(0x55).to_share_code();
        let encoded = code.strip_prefix(PREFIX).unwrap();
        assert_eq!(rejected(""), ShareCodeError::MissingPrefix);
        assert_eq!(rejected(encoded), ShareCodeError::MissingPrefix);
        assert_eq!(
            rejected(&format!("Shaar-{encoded}")),
            ShareCodeError::MissingPrefix
        );
        assert_eq!(
            rejected(&format!("SHAAR-{encoded}")),
            ShareCodeError::MissingPrefix
        );
        assert_eq!(
            rejected(&format!("share-{encoded}")),
            ShareCodeError::MissingPrefix
        );
    }

    #[test]
    fn invalid_base58_and_wrong_lengths_are_refused() {
        let key = key(0x66);
        let code = key.to_share_code();
        let encoded = code.strip_prefix(PREFIX).unwrap();
        for excluded in ['0', 'O', 'I', 'l'] {
            let bad = format!("{PREFIX}{excluded}{}", &encoded[1..]);
            assert_eq!(rejected(&bad), ShareCodeError::InvalidBase58, "{excluded}");
        }
        assert_eq!(rejected("shaar-not base58"), ShareCodeError::InvalidBase58);
        assert_eq!(rejected("shaar-"), ShareCodeError::WrongLength);
        let payload = payload_for(key);
        assert_eq!(
            rejected(&code_of(&payload[..PAYLOAD_LEN - 1])),
            ShareCodeError::WrongLength
        );
        let mut long = payload.to_vec();
        long.push(0);
        assert_eq!(rejected(&code_of(&long)), ShareCodeError::WrongLength);
        let too_long = "1".repeat(MAX_ENCODED + 1);
        assert_eq!(
            rejected(&format!("{PREFIX}{too_long}")),
            ShareCodeError::WrongLength
        );
    }

    #[test]
    fn version_kind_and_checksum_are_validated_in_order() {
        let valid = payload_for(key(0x77));
        assert_eq!(PeerKey::from_share_code(&code_of(&valid)), Ok(key(0x77)));
        let mut version = valid;
        version[0] = VERSION + 1;
        let sum = checksum(&version[..BODY_LEN]);
        version[BODY_LEN..].copy_from_slice(&sum);
        assert_eq!(rejected(&code_of(&version)), ShareCodeError::UnknownVersion);
        let mut stale_version = valid;
        stale_version[0] = VERSION + 1;
        assert_eq!(
            rejected(&code_of(&stale_version)),
            ShareCodeError::UnknownVersion
        );
        let mut kind = valid;
        kind[1] = 1;
        let sum = checksum(&kind[..BODY_LEN]);
        kind[BODY_LEN..].copy_from_slice(&sum);
        assert_eq!(rejected(&code_of(&kind)), ShareCodeError::WrongKind);
        let mut kind2 = valid;
        kind2[1] = 2;
        let sum = checksum(&kind2[..BODY_LEN]);
        kind2[BODY_LEN..].copy_from_slice(&sum);
        assert_eq!(rejected(&code_of(&kind2)), ShareCodeError::WrongKind);
        let mut stale_kind = valid;
        stale_kind[1] = 1;
        assert_eq!(rejected(&code_of(&stale_kind)), ShareCodeError::WrongKind);
        let mut checksum_flip = valid;
        checksum_flip[BODY_LEN] ^= 1;
        assert_eq!(
            rejected(&code_of(&checksum_flip)),
            ShareCodeError::ChecksumMismatch
        );
        let mut key_flip = valid;
        key_flip[KEY_AT] ^= 1;
        assert_eq!(
            rejected(&code_of(&key_flip)),
            ShareCodeError::ChecksumMismatch
        );
    }

    #[test]
    fn a_value_that_is_not_a_public_key_is_refused_after_the_checksum() {
        let mut bytes = [0u8; KEY_LEN];
        bytes[0] = 2;
        assert!(PeerKey::from_bytes(bytes).is_err());
        let mut payload = [0u8; PAYLOAD_LEN];
        payload[0] = VERSION;
        payload[1] = KIND;
        payload[KEY_AT..BODY_LEN].copy_from_slice(&bytes);
        let sum = checksum(&payload[..BODY_LEN]);
        payload[BODY_LEN..].copy_from_slice(&sum);
        assert_eq!(rejected(&code_of(&payload)), ShareCodeError::NotAPublicKey);
    }

    #[test]
    fn a_secret_key_text_is_refused_as_another_version_without_echo() {
        let secret = Identity::from_seed([0x88; 32])
            .export_text()
            .expect("export");
        assert_eq!(rejected(secret.as_str()), ShareCodeError::MissingPrefix);
        let mut prefixed = String::from(PREFIX);
        prefixed.push_str(secret.as_str());
        let error = rejected(&prefixed);
        assert_eq!(error, ShareCodeError::UnknownVersion);
        assert!(!error.to_string().contains(&secret[..8]));
        assert!(!format!("{error:?}").contains(&secret[..8]));
        assert!(!error.to_string().contains(secret.as_str()));
    }
}
