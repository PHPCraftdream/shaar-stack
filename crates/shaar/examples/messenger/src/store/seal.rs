//! The primitives of the stores: OS randomness, Argon2id for the password, HKDF for the
//! per-purpose keys, and XChaCha20-Poly1305 with a fresh random nonce for every sealing.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use shaar::identity::KeyCost;
use zeroize::Zeroizing;

pub(in crate::store) const KEY_LEN: usize = 32;
pub(in crate::store) const NONCE_LEN: usize = 24;
pub(in crate::store) const TAG_LEN: usize = 16;

/// A secret key, wiped on drop.
pub(in crate::store) type Key = Zeroizing<[u8; KEY_LEN]>;

/// A source of random bytes: [`os_random`], or a failing one in a test.
pub(in crate::store) type Random = fn(&mut [u8]) -> Result<(), NoRandom>;

/// The random source failed; nothing may be written with what would stand in for it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::store) struct NoRandom;

/// The random source of the operating system.
pub(in crate::store) fn os_random(bytes: &mut [u8]) -> Result<(), NoRandom> {
    getrandom::fill(bytes).map_err(|_| NoRandom)
}

/// Encrypts `buf` in place under a fresh random nonce and returns the nonce and the tag.
/// Without a nonce from `random` nothing is encrypted.
pub(in crate::store) fn seal(
    key: &[u8; KEY_LEN],
    random: Random,
    aad: &[u8],
    buf: &mut [u8],
) -> Result<([u8; NONCE_LEN], [u8; TAG_LEN]), NoRandom> {
    let mut nonce = [0; NONCE_LEN];
    random(&mut nonce)?;
    let tag = XChaCha20Poly1305::new(key.into())
        .encrypt_in_place_detached(XNonce::from_slice(&nonce), aad, buf)
        .expect("a store buffer is far below the cipher's limit");
    Ok((nonce, tag.into()))
}

/// Decrypts `buf` in place; `false` for a wrong key or any changed byte, and `buf` is then
/// not a plaintext.
#[must_use]
pub(in crate::store) fn open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> bool {
    XChaCha20Poly1305::new(key.into())
        .decrypt_in_place_detached(XNonce::from_slice(nonce), aad, buf, Tag::from_slice(tag))
        .is_ok()
}

/// Argon2id of the password. `None` for a cost outside the bounds of the SDK's key files,
/// which is refused before any memory is taken.
pub(in crate::store) fn password_key(password: &str, salt: &[u8], cost: KeyCost) -> Option<Key> {
    if !cost.within_bounds() {
        return None;
    }
    let lanes = u32::from(cost.lanes);
    let params = Params::new(cost.memory_kib, cost.passes, lanes, Some(KEY_LEN)).ok()?;
    let mut blocks = Zeroizing::new(vec![Block::default(); params.block_count()]);
    let mut key = Zeroizing::new([0_u8; KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password.as_bytes(), salt, &mut key[..], &mut blocks[..])
        .ok()?;
    Some(key)
}

/// The key of one purpose under the master key of one store.
pub(in crate::store) fn subkey(master: &[u8; KEY_LEN], salt: &[u8], purpose: &str) -> Key {
    let mut key = Zeroizing::new([0_u8; KEY_LEN]);
    Hkdf::<Sha256>::new(Some(salt), master)
        .expand(purpose.as_bytes(), &mut key[..])
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    key
}
