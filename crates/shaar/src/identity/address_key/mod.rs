// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! L3b: the published address list sealed under a key the client must know.
//!
//! The address key is a 32-byte secret kept in a file of the identity-key format (the same
//! open-handle permission checks apply). A Server that publishes `encrypted` seals the address
//! list under it; a Client that holds the same key opens it. Nobody else learns the addresses.
//!
//! Sealing: the AEAD key is derived with HKDF-SHA256 from the secret, the Server key, a fresh
//! random salt, the purpose label, and the signed timestamp. The cipher uses a fixed nonce; its
//! safety depends on the derived key material not repeating. The associated data also binds the
//! record to its Server key and signed timestamp. The sealed list travels in the `user-data`
//! attribute of the record (at most 245 characters), which holds exactly one key.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::error::IdentityError;
use super::store::load_blocking;

/// Bytes of an address key.
const KEY_BYTES: usize = 32;
/// Marks a sealed `user-data` value; the digit is the format version.
pub(crate) const MARK: &str = "shaar2.";
/// Previous sealed-value mark, recognized only to reject it without a legacy fallback.
const LEGACY_MARK: &str = "shaar1.";
/// Longest `user-data` value the record format allows.
const MAX_USER_DATA: usize = 245;
/// Most addresses a record carries.
const MAX_ADDRESSES: usize = 4;
const SALT_BYTES: usize = 16;
const TAG_BYTES: usize = 16;
/// Salt, tag, the count byte and one IPv4 entry: the smallest valid blob.
const MIN_BLOB: usize = SALT_BYTES + TAG_BYTES + 1 + 7;
const PURPOSE: &[u8] = b"shaar address seal v2";
const HKDF_INFO_BYTES: usize = PURPOSE.len() + 8;
const AAD_LABEL: &[u8] = b"shaar-addr-seal-v2";
const AAD_BYTES: usize = AAD_LABEL.len() + 32 + 8;

/// Why a sealed value was not produced or not opened. Never carries key or address material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SealError {
    /// Not a sealed value, or malformed encoding or length.
    Format,
    /// Wrong key, or the value or its context (Server key, timestamp) was altered.
    Authentication,
    /// A recognized sealed-value version has no compatible opener.
    UnsupportedVersion,
    /// No address, too many, or a malformed address list.
    Addresses,
    /// The sealed value would not fit the record.
    TooLarge,
}

/// The secret a Client must hold to read an encrypted record. `Debug` is redacted and the bytes
/// are erased on drop. Not `Clone`: the runtime duplicates it only through the crate-private
/// [`AddressKey::duplicate`], so no public API can quietly spread copies of the secret.
pub struct AddressKey(Zeroizing<[u8; KEY_BYTES]>);

impl fmt::Debug for AddressKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AddressKey(..)")
    }
}

impl AddressKey {
    /// Generates a fresh address key from the same OS-backed entropy as identity generation.
    pub fn generate() -> Self {
        Self(Zeroizing::new(iroh_base::SecretKey::generate().to_bytes()))
    }

    /// Duplicates the key for the publisher and the resolver. The copy is a fresh
    /// `Zeroizing<[u8; 32]>`, erased on drop like the original; the bytes are never exposed.
    pub(crate) fn duplicate(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }

    pub(super) fn matches_identity(&self, identity: &super::Identity) -> bool {
        let seed = Zeroizing::new(identity.secret.to_bytes());
        *self.0 == *seed
    }

    /// Loads a key file: exactly 32 bytes, owner-only, checked on the opened handle.
    ///
    /// The blocking file I/O runs in `tokio::task::spawn_blocking` so a slow or contended disk
    /// cannot stall the async reactor. cancel-safe: NO — an already-running OS read continues
    /// after the waiter is dropped; loading performs no writes.
    pub async fn load(path: impl Into<PathBuf>) -> Result<Self, IdentityError> {
        let path = path.into();
        let bytes = tokio::task::spawn_blocking(move || load_blocking(&path))
            .await
            .map_err(|e| IdentityError::Io(std::io::Error::other(e)))??;
        Ok(Self(bytes))
    }

    /// The blocking core behind [`AddressKey::load`], for the startup path that already runs on
    /// a blocking worker. Visibility is crate-only. Blocking: call it from `spawn_blocking`.
    pub(crate) fn load_blocking(path: &std::path::Path) -> Result<Self, IdentityError> {
        Ok(Self(load_blocking(path)?))
    }

    /// Writes a NEW key file at `path` from an existing key; never overwrites an existing one.
    /// The key is staged as an owned `Zeroizing<[u8; 32]>` copy for the blocking worker, so
    /// every duplicate is erased on drop. cancel-safe: NO — a running worker may finish creation
    /// after the waiter is dropped.
    pub async fn store_new(&self, path: impl Into<PathBuf>) -> Result<(), IdentityError> {
        let path = path.into();
        let staged = Zeroizing::new(*self.0);
        tokio::task::spawn_blocking(move || super::store::create_new_blocking(&path, &staged))
            .await
            .map_err(|e| IdentityError::Io(std::io::Error::other(e)))?
    }

    /// The portable text form: base58 of a version byte, an address-key kind byte, the seed
    /// and a checksum. NOT interchangeable with an identity-key text. Zeroized buffer.
    pub fn export_text(&self) -> Result<Zeroizing<String>, IdentityError> {
        super::store::text::encode(&self.0, super::store::text::KeyKind::Address)
    }

    /// Reads an ADDRESS key from text; not-a-key and bad checksums are refused, an
    /// identity-key text is a `KeyKindMismatch`. Errors never echo any part of `text`.
    pub fn import_text(text: &str) -> Result<Self, IdentityError> {
        Ok(Self(super::store::text::decode(
            text,
            super::store::text::KeyKind::Address,
        )?))
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: [u8; KEY_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

/// Whether a `user-data` value is a sealed address list.
pub(crate) fn is_sealed(value: &str) -> bool {
    value.starts_with(MARK) || value.starts_with(LEGACY_MARK)
}

/// Seals `addresses` for the record of `server` signed at `timestamp_us`.
#[cfg(test)]
pub(crate) fn seal_addresses(
    key: &AddressKey,
    server: &[u8; 32],
    timestamp_us: u64,
    addresses: &[SocketAddr],
) -> Result<String, SealError> {
    seal_payload(key, server, timestamp_us, addresses, &[])
}

/// Seals addresses with optional Ygg listener advertisements in the same bounded payload.
pub(crate) fn seal_payload(
    key: &AddressKey,
    server: &[u8; 32],
    timestamp_us: u64,
    addresses: &[SocketAddr],
    ygg_peers: &[String],
) -> Result<String, SealError> {
    let plain = encode_payload(addresses, ygg_peers)?;
    seal_plain(key, server, timestamp_us, &plain)
}

fn encode_payload(
    addresses: &[SocketAddr],
    ygg_peers: &[String],
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let count = u8::try_from(addresses.len()).map_err(|_| SealError::Addresses)?;
    if count == 0 || usize::from(count) > MAX_ADDRESSES {
        return Err(SealError::Addresses);
    }
    const LIMIT: usize = (MAX_USER_DATA - MARK.len()) * 3 / 4 - SALT_BYTES - TAG_BYTES;
    let mut plain = Zeroizing::new(Vec::with_capacity(LIMIT));
    plain.push(count);
    for address in addresses {
        write_socket(&mut plain, 0, *address);
    }
    append_listeners(&mut plain, ygg_peers);
    Ok(plain)
}

fn write_socket(out: &mut Vec<u8>, scheme: u8, address: SocketAddr) {
    match address.ip() {
        IpAddr::V4(ip) => {
            out.push(scheme | 4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(scheme | 6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&address.port().to_be_bytes());
}

// High nibble: TCP or TLS. Low nibble: family. At most 4 + 2 * 19 bytes.
fn append_listeners(out: &mut Vec<u8>, peers: &[String]) {
    let start = out.len();
    for peer in peers {
        if !crate::config::address_scope::valid_ygg_advertisement(peer) {
            continue;
        }
        let Some((scheme, socket)) = peer.split_once("://") else {
            continue;
        };
        let scheme = match scheme {
            "tcp" => 0x10,
            "tls" => 0x20,
            _ => continue,
        };
        let Ok(address) = socket.parse() else {
            continue;
        };
        if out.len() == start {
            out.extend_from_slice(b"YG2\0");
        }
        write_socket(out, scheme, address);
        out[start + 3] += 1;
        if out[start + 3] == 2 {
            break;
        }
    }
}

pub(crate) fn listener_text(peers: &[String]) -> Option<String> {
    let mut bytes = Vec::new();
    append_listeners(&mut bytes, peers);
    (!bytes.is_empty()).then(|| base64url_encode(&bytes))
}

pub(crate) fn parse_listener_text(value: &str) -> Vec<String> {
    base64url_decode(value)
        .as_deref()
        .and_then(parse_listeners)
        .unwrap_or_default()
}

fn seal_plain(
    key: &AddressKey,
    server: &[u8; 32],
    timestamp_us: u64,
    plain: &[u8],
) -> Result<String, SealError> {
    let salt = random_salt();
    seal_plain_with_salt(key, server, timestamp_us, plain, &salt)
}

#[cfg(test)]
fn seal_payload_with_salt(
    key: &AddressKey,
    server: &[u8; 32],
    timestamp_us: u64,
    addresses: &[SocketAddr],
    ygg_peers: &[String],
    salt: &[u8; SALT_BYTES],
) -> Result<String, SealError> {
    let plain = encode_payload(addresses, ygg_peers)?;
    seal_plain_with_salt(key, server, timestamp_us, &plain, salt)
}

fn seal_plain_with_salt(
    key: &AddressKey,
    server: &[u8; 32],
    timestamp_us: u64,
    plain: &[u8],
    salt: &[u8; SALT_BYTES],
) -> Result<String, SealError> {
    let sealed = cipher(key, server, timestamp_us, salt)?
        .encrypt(
            &Nonce::from([0u8; 12]),
            Payload {
                msg: plain,
                aad: &aad(server, timestamp_us),
            },
        )
        .map_err(|_| SealError::Format)?;
    let mut blob = Vec::with_capacity(SALT_BYTES + sealed.len());
    blob.extend_from_slice(salt);
    blob.extend_from_slice(&sealed);
    let value = format!("{MARK}{}", base64url_encode(&blob));
    if value.len() > MAX_USER_DATA {
        return Err(SealError::TooLarge);
    }
    Ok(value)
}

/// Opens a sealed value of the record of `server` signed at `timestamp_us`.
#[cfg(test)]
pub(crate) fn open_addresses(
    key: &AddressKey,
    server: &[u8; 32],
    timestamp_us: u64,
    value: &str,
) -> Result<Vec<SocketAddr>, SealError> {
    open_payload(key, server, timestamp_us, value).map(|(addresses, _)| addresses)
}

/// Opens addresses and any valid, bounded Ygg listener advertisements.
pub(crate) fn open_payload(
    key: &AddressKey,
    server: &[u8; 32],
    timestamp_us: u64,
    value: &str,
) -> Result<(Vec<SocketAddr>, Vec<String>), SealError> {
    if value.len() > MAX_USER_DATA {
        return Err(SealError::TooLarge);
    }
    let encoded = if let Some(encoded) = value.strip_prefix(MARK) {
        encoded
    } else if value.starts_with(LEGACY_MARK) {
        return Err(SealError::UnsupportedVersion);
    } else {
        return Err(SealError::Format);
    };
    let blob = base64url_decode(encoded).ok_or(SealError::Format)?;
    if blob.len() < MIN_BLOB {
        return Err(SealError::Format);
    }
    let (salt, sealed) = blob.split_at(SALT_BYTES);
    let plain = Zeroizing::new(
        cipher(key, server, timestamp_us, salt)?
            .decrypt(
                &Nonce::from([0u8; 12]),
                Payload {
                    msg: sealed,
                    aad: &aad(server, timestamp_us),
                },
            )
            .map_err(|_| SealError::Authentication)?,
    );
    parse_payload(&plain)
}

/// The salt is not secret; it comes from the same OS-backed entropy as identity generation, so
/// no further dependency is needed.
fn random_salt() -> [u8; SALT_BYTES] {
    let bytes = Zeroizing::new(iroh_base::SecretKey::generate().to_bytes());
    let mut salt = [0u8; SALT_BYTES];
    salt.copy_from_slice(&bytes[..SALT_BYTES]);
    salt
}

fn cipher(
    key: &AddressKey,
    server: &[u8; 32],
    timestamp_us: u64,
    salt: &[u8],
) -> Result<ChaCha20Poly1305, SealError> {
    let mut hkdf_salt = [0u8; 32 + SALT_BYTES];
    hkdf_salt[..32].copy_from_slice(server);
    hkdf_salt[32..32 + salt.len()].copy_from_slice(salt);
    let hkdf = Hkdf::<Sha256>::new(Some(&hkdf_salt), &key.0[..]);
    let mut info = [0u8; HKDF_INFO_BYTES];
    info[..PURPOSE.len()].copy_from_slice(PURPOSE);
    info[PURPOSE.len()..].copy_from_slice(&timestamp_us.to_be_bytes());
    let mut derived = Zeroizing::new([0u8; 32]);
    hkdf.expand(&info, &mut derived[..])
        .map_err(|_| SealError::Format)?;
    ChaCha20Poly1305::new_from_slice(&derived[..]).map_err(|_| SealError::Format)
}

fn aad(server: &[u8; 32], timestamp_us: u64) -> [u8; AAD_BYTES] {
    let mut bytes = [0u8; AAD_BYTES];
    bytes[..AAD_LABEL.len()].copy_from_slice(AAD_LABEL);
    bytes[AAD_LABEL.len()..AAD_LABEL.len() + 32].copy_from_slice(server);
    bytes[AAD_LABEL.len() + 32..].copy_from_slice(&timestamp_us.to_be_bytes());
    bytes
}

fn take(bytes: &[u8], length: usize) -> Option<(&[u8], &[u8])> {
    bytes.split_at_checked(length)
}

fn parse_payload(plain: &[u8]) -> Result<(Vec<SocketAddr>, Vec<String>), SealError> {
    let (addresses, rest) = parse_addresses(plain)?;
    Ok((addresses, parse_listeners(rest).unwrap_or_default()))
}

fn parse_listeners(bytes: &[u8]) -> Option<Vec<String>> {
    let (&count, mut rest) = bytes.strip_prefix(b"YG2")?.split_first()?;
    if !(1..=2).contains(&count) {
        return None;
    }
    let mut peers = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let (&tag, body) = rest.split_first()?;
        let scheme = match tag & 0xf0 {
            0x10 => "tcp",
            0x20 => "tls",
            _ => return None,
        };
        let (address, tail) = read_socket(tag & 0x0f, body)?;
        let peer = format!("{scheme}://{address}");
        if !crate::config::address_scope::valid_ygg_advertisement(&peer) {
            return None;
        }
        peers.push(peer);
        rest = tail;
    }
    rest.is_empty().then_some(peers)
}

fn read_socket(family: u8, bytes: &[u8]) -> Option<(SocketAddr, &[u8])> {
    let (ip, tail) = match family {
        4 => {
            let (octets, tail) = take(bytes, 4)?;
            let octets: [u8; 4] = octets.try_into().ok()?;
            (IpAddr::V4(Ipv4Addr::from(octets)), tail)
        }
        6 => {
            let (octets, tail) = take(bytes, 16)?;
            let octets: [u8; 16] = octets.try_into().ok()?;
            (IpAddr::V6(Ipv6Addr::from(octets)), tail)
        }
        _ => return None,
    };
    let (port, tail) = take(tail, 2)?;
    let port = u16::from_be_bytes(port.try_into().ok()?);
    Some((SocketAddr::new(ip, port), tail))
}

fn parse_addresses(plain: &[u8]) -> Result<(Vec<SocketAddr>, &[u8]), SealError> {
    let (&count, mut rest) = plain.split_first().ok_or(SealError::Addresses)?;
    if count == 0 || usize::from(count) > MAX_ADDRESSES {
        return Err(SealError::Addresses);
    }
    let mut addresses = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let (&family, tail) = rest.split_first().ok_or(SealError::Addresses)?;
        let (address, tail) = read_socket(family, tail).ok_or(SealError::Addresses)?;
        addresses.push(address);
        rest = tail;
    }
    Ok((addresses, rest))
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// RFC 4648 base64url without padding.
fn base64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        let sextets = [
            first >> 2,
            ((first & 0b11) << 4) | (second >> 4),
            ((second & 0b1111) << 2) | (third >> 6),
            third & 0b11_1111,
        ];
        for sextet in &sextets[..chunk.len() + 1] {
            out.push(char::from(ALPHABET[usize::from(*sextet)]));
        }
    }
    out
}

fn sextet(character: u8) -> Option<u8> {
    match character {
        b'A'..=b'Z' => Some(character - b'A'),
        b'a'..=b'z' => Some(character - b'a' + 26),
        b'0'..=b'9' => Some(character - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Strict decode: only the alphabet, a possible length, and zero trailing bits.
fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3 + 2);
    for chunk in bytes.chunks(4) {
        let mut values = [0u8; 4];
        for (slot, character) in values.iter_mut().zip(chunk) {
            *slot = sextet(*character)?;
        }
        out.push((values[0] << 2) | (values[1] >> 4));
        match chunk.len() {
            2 => {
                if values[1] & 0b1111 != 0 {
                    return None;
                }
            }
            3 => {
                out.push((values[1] << 4) | (values[2] >> 2));
                if values[2] & 0b11 != 0 {
                    return None;
                }
            }
            _ => {
                out.push((values[1] << 4) | (values[2] >> 2));
                out.push((values[2] << 6) | values[3]);
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod facade_tests;
#[cfg(test)]
mod tests;
