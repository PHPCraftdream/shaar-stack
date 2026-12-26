//! `PeerKey`: the public Ed25519 identity of a Server or a Client.
//!
//! Text form: 64 hexadecimal characters (either case) or the base32 form of
//! the underlying key type; printing is lowercase hex.

use std::fmt;
use std::net::Ipv6Addr;
use std::str::FromStr;

use iroh_base::PublicKey;
use libp2p_identity::PeerId;

use super::Identity;

/// A public Ed25519 key. For a Server it is the whole address: a Client that
/// knows it can find and reach the Server; for a Client it is the entry in a
/// Server's allowlist.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerKey([u8; 32]);

/// Why a key could not be built or parsed; never carries the rejected text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyError {
    /// The text is not a valid encoding of a 32-byte key.
    InvalidEncoding,
    /// The 32 bytes are not a valid Ed25519 public key.
    NotAPublicKey,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidEncoding => "invalid public key encoding",
            Self::NotAPublicKey => "bytes are not an Ed25519 public key",
        })
    }
}

impl std::error::Error for KeyError {}

impl PeerKey {
    /// The public key of `identity`.
    pub fn of(identity: &Identity) -> Self {
        Self(identity.public_key_bytes())
    }

    /// Validates 32 raw bytes as an Ed25519 public key.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, KeyError> {
        PublicKey::from_bytes(&bytes)
            .map(|key| Self(*key.as_bytes()))
            .map_err(|_| KeyError::NotAPublicKey)
    }

    /// The 32 raw bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The three lines the command line prints for a key: its text, the derived libp2p
    /// `PeerId` and the derived Yggdrasil address.
    pub fn summary_lines(&self) -> [String; 3] {
        [
            format!("public_key={self}"),
            format!("peer_id={}", self.peer_id()),
            format!("ygg_ip={}", self.ygg_ip()),
        ]
    }

    /// The libp2p `PeerId` text (base58) derived from this key.
    pub fn peer_id(&self) -> String {
        let mut bytes = [0u8; 38];
        bytes[..6].copy_from_slice(&[0x00, 0x24, 0x08, 0x01, 0x12, 0x20]);
        bytes[6..].copy_from_slice(&self.0);
        PeerId::from_bytes(&bytes)
            .expect("an identity multihash over 32 bytes is a valid PeerId")
            .to_string()
    }

    /// The Yggdrasil address derived from this key (one-way).
    pub fn ygg_ip(&self) -> Ipv6Addr {
        super::ygg_address_of(&self.0)
    }

    pub(crate) fn to_iroh(self) -> PublicKey {
        PublicKey::from_bytes(&self.0).expect("a PeerKey always holds a valid public key")
    }

    pub(crate) fn from_iroh(key: PublicKey) -> Self {
        Self(*key.as_bytes())
    }
}

impl fmt::Display for PeerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for PeerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerKey({self})")
    }
}

impl FromStr for PeerKey {
    type Err = KeyError;

    fn from_str(text: &str) -> Result<Self, KeyError> {
        if text.trim_start().starts_with("shaar-") {
            return Self::from_share_code(text).map_err(|_| KeyError::InvalidEncoding);
        }
        // 64 hex digits in either case; any other length goes to the key type's own
        // text forms.
        if text.len() == 64 {
            return Self::parse_hex_key(text).ok_or(KeyError::InvalidEncoding);
        }
        text.parse::<PublicKey>()
            .map(Self::from_iroh)
            .map_err(|_| KeyError::InvalidEncoding)
    }
}

impl From<&Identity> for PeerKey {
    fn from(identity: &Identity) -> Self {
        Self::of(identity)
    }
}

impl PeerKey {
    /// Exactly 64 hex digits of either case that form a valid public key.
    pub(crate) fn parse_hex_key(text: &str) -> Option<PeerKey> {
        if text.len() != 64 {
            return None;
        }
        let mut bytes = [0u8; 32];
        for (slot, pair) in bytes
            .iter_mut()
            .zip(text.as_bytes().as_chunks::<2>().0.iter())
        {
            let digit = |value: u8| char::from(value).to_digit(16);
            *slot = u8::try_from(digit(pair[0])? * 16 + digit(pair[1])?).ok()?;
        }
        PeerKey::from_bytes(bytes).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_through_iroh_and_rejects_invalid_bytes() {
        let identity = Identity::from_seed([0x11; 32]);
        let key = PeerKey::of(&identity);
        let iroh = key.to_iroh();
        assert_eq!(PeerKey::from_iroh(iroh), key);
        // The text forms survive the roundtrip in both directions.
        let text = key.to_string();
        assert_eq!(text.parse::<PeerKey>(), Ok(key));
        assert_eq!(PeerKey::from_str(&iroh.to_string()), Ok(key));
        // y = 2 is not the y-coordinate of any curve point, so it does not decompress.
        let mut not_on_curve = [0u8; 32];
        not_on_curve[0] = 2;
        assert_eq!(
            PeerKey::from_bytes(not_on_curve),
            Err(KeyError::NotAPublicKey)
        );
    }
}
