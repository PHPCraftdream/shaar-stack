//! The keys file that moves a messenger to another device: own secret keys and the contacts'
//! public keys, sealed under a password of its own.
//!
//! Layout: the magic `SHAARMXP` (8), the version (1), the Argon2id cost (memory in KiB 4,
//! passes 4, lanes 1; big-endian) and the salt (16), which are the associated data, then the
//! nonce (24), the sealed JSON padded with spaces to a multiple of 4 KiB, and the tag (16).
//! Everything in a file is bounded before it is kept, and the cost before any memory is taken.

use std::fmt;

use serde::{Deserialize, Serialize};
use shaar::identity::{Identity, KeyCost};
use zeroize::Zeroizing;

use crate::core::contacts::{MAX_CONTACTS_PER_ADDRESS, MAX_KEYS_PER_CONTACT};
use crate::core::state::{
    Bundle, BundleAddress, BundleContact, MAX_ADDRESSES, MAX_CUT_MARKS,
};
use crate::core::{DISPLAY_NAME_MAX, DisplayName};
use crate::store::journal::codec::{Key, Mark, Seq, Text, Trust, Wiped};
use crate::store::seal::{self, NONCE_LEN, TAG_LEN};

/// Longest keys file that is written or read (32 MiB).
pub const MAX_FILE_BYTES: usize = 32 * 1024 * 1024;

const MAGIC: &[u8; 8] = b"SHAARMXP";
const VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const PAD: usize = 4096;
/// Bytes of the longest display name.
const NAME_BYTES: usize = 4 * DISPLAY_NAME_MAX;
/// Bytes of the longest text form of a key.
const SECRET_BYTES: usize = 64;

const VERSION_AT: usize = MAGIC.len();
const MEMORY_AT: usize = VERSION_AT + 1;
const PASSES_AT: usize = MEMORY_AT + 4;
const LANES_AT: usize = PASSES_AT + 4;
const SALT_AT: usize = LANES_AT + 1;
const NONCE_AT: usize = SALT_AT + SALT_LEN;
const BODY_AT: usize = NONCE_AT + NONCE_LEN;

/// Why a keys file was not made or not read; carries nothing of it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BundleError {
    /// A wrong password, or a damaged or foreign file.
    WrongOrDamaged,
    /// A newer version of the program wrote the file.
    Newer,
    /// The file is above [`MAX_FILE_BYTES`].
    TooLarge,
    /// The cost asked for is outside the bounds, or the system gave no random bytes.
    Failed,
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WrongOrDamaged => "wrong password or damaged keys file",
            Self::Newer => "the keys file is from a newer version",
            Self::TooLarge => "the keys file is too large",
            Self::Failed => "the keys file could not be sealed",
        })
    }
}

impl std::error::Error for BundleError {}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File<'a> {
    #[serde(borrow)]
    addresses: Seq<Address<'a>, MAX_ADDRESSES>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Address<'a> {
    #[serde(borrow)]
    name: Text<'a, NAME_BYTES>,
    #[serde(borrow)]
    secret: Text<'a, SECRET_BYTES>,
    #[serde(borrow)]
    contacts: Seq<Contact<'a>, MAX_CONTACTS_PER_ADDRESS>,
    cuts: Seq<Cut, MAX_CUT_MARKS>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contact<'a> {
    #[serde(borrow)]
    name: Text<'a, NAME_BYTES>,
    keys: Seq<Key, MAX_KEYS_PER_CONTACT>,
    current: Key,
    spent: Seq<Key, MAX_KEYS_PER_CONTACT>,
    trust: Trust,
    offered: Option<Offer>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    target: Key,
    asker: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cut {
    key: Key,
    state: Mark,
}

/// The sealed file of `bundle` under `password`. Blocks: it derives the key.
pub fn seal_bundle(
    bundle: &Bundle,
    password: &str,
    cost: KeyCost,
) -> Result<Vec<u8>, BundleError> {
    let secrets = bundle
        .addresses
        .iter()
        .map(|address| address.identity.export_text())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| BundleError::Failed)?;
    let file = File {
        addresses: Seq(bundle
            .addresses
            .iter()
            .zip(&secrets)
            .map(|(address, secret)| encoded(address, secret))
            .collect()),
    };
    let mut plain = Wiped::default();
    serde_json::to_writer(&mut plain, &file).map_err(|_| BundleError::Failed)?;
    let length = plain.bytes().len().next_multiple_of(PAD);
    let total = BODY_AT + length + TAG_LEN;
    if total > MAX_FILE_BYTES {
        return Err(BundleError::TooLarge);
    }
    // Reserved whole, so that no copy of the plaintext is left behind by a move; wiped on
    // every return before it is sealed.
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&cost.memory_kib.to_be_bytes());
    out.extend_from_slice(&cost.passes.to_be_bytes());
    out.push(cost.lanes);
    out.resize(BODY_AT, 0);
    seal::os_random(&mut out[SALT_AT..NONCE_AT]).map_err(|_| BundleError::Failed)?;
    let key =
        seal::password_key(password, &out[SALT_AT..NONCE_AT], cost).ok_or(BundleError::Failed)?;
    out.extend_from_slice(plain.bytes());
    out.resize(BODY_AT + length, b' ');
    let (header, rest) = out.split_at_mut(NONCE_AT);
    let (nonce_place, body) = rest.split_at_mut(NONCE_LEN);
    let (nonce, tag) =
        seal::seal(&key, seal::os_random, header, body).map_err(|_| BundleError::Failed)?;
    nonce_place.copy_from_slice(&nonce);
    out.extend_from_slice(&tag);
    Ok(std::mem::take(&mut *out))
}

fn encoded<'a>(address: &'a BundleAddress, secret: &'a str) -> Address<'a> {
    let keys = |held: &[shaar::PeerKey]| Seq(held.iter().copied().map(Key).collect());
    Address {
        name: Text::of(address.name.as_str()),
        secret: Text::of(secret),
        contacts: Seq(address
            .contacts
            .iter()
            .map(|contact| Contact {
                name: Text::of(contact.name.as_str()),
                keys: keys(&contact.keys),
                current: Key(contact.current),
                spent: keys(&contact.spent),
                trust: contact.trust.into(),
                offered: contact.offered.map(|(target, asker)| Offer {
                    target: Key(target),
                    asker,
                }),
            })
            .collect()),
        cuts: Seq(address
            .cuts
            .iter()
            .map(|&(key, state)| Cut {
                key: Key(key),
                state: state.into(),
            })
            .collect()),
    }
}

/// The bundle of a keys file. A file that is not of this format, or asks for a cost outside
/// the bounds, costs no derivation. Blocks: it derives the key.
pub fn open_bundle(file: &[u8], password: &str) -> Result<Bundle, BundleError> {
    if file.len() > MAX_FILE_BYTES {
        return Err(BundleError::TooLarge);
    }
    if file.len() <= VERSION_AT || !file.starts_with(MAGIC) {
        return Err(BundleError::WrongOrDamaged);
    }
    if file[VERSION_AT] > VERSION {
        return Err(BundleError::Newer);
    }
    let length = file.len().checked_sub(BODY_AT + TAG_LEN);
    if file[VERSION_AT] != VERSION || length.is_none_or(|n| n == 0 || !n.is_multiple_of(PAD)) {
        return Err(BundleError::WrongOrDamaged);
    }
    let word = |at: usize| {
        let mut word = [0; 4];
        word.copy_from_slice(&file[at..at + 4]);
        u32::from_be_bytes(word)
    };
    let cost = KeyCost {
        memory_kib: word(MEMORY_AT),
        passes: word(PASSES_AT),
        lanes: file[LANES_AT],
    };
    let key = seal::password_key(password, &file[SALT_AT..NONCE_AT], cost)
        .ok_or(BundleError::WrongOrDamaged)?;
    let tag_at = file.len() - TAG_LEN;
    let mut nonce = [0; NONCE_LEN];
    nonce.copy_from_slice(&file[NONCE_AT..BODY_AT]);
    let mut tag = [0; TAG_LEN];
    tag.copy_from_slice(&file[tag_at..]);
    let mut body = Zeroizing::new(file[BODY_AT..tag_at].to_vec());
    if !seal::open(&key, &nonce, &file[..NONCE_AT], &mut body, &tag) {
        return Err(BundleError::WrongOrDamaged);
    }
    decoded(&body).ok_or(BundleError::WrongOrDamaged)
}

/// `None` for anything that is not a bundle within its bounds. The cause is dropped: it may
/// quote the text.
fn decoded(body: &[u8]) -> Option<Bundle> {
    let file: File<'_> = serde_json::from_slice(body).ok()?;
    let name = |text: &str| DisplayName::new(text).ok();
    let keys = |held: Seq<Key, MAX_KEYS_PER_CONTACT>| -> Vec<_> {
        held.0.into_iter().map(|key| key.0).collect()
    };
    let count = file.addresses.0.len();
    let mut cuts = 0;
    let mut addresses: Vec<BundleAddress> = Vec::with_capacity(count);
    for address in file.addresses.0 {
        let identity = Identity::from_text(address.secret.as_str()).ok()?;
        let public = identity.public_key_bytes();
        if addresses
            .iter()
            .any(|held| held.identity.public_key_bytes() == public)
        {
            return None;
        }
        cuts += address.cuts.0.len();
        if cuts > MAX_CUT_MARKS {
            return None;
        }
        let mut contacts = Vec::with_capacity(address.contacts.0.len());
        for contact in address.contacts.0 {
            let offered = match contact.offered {
                Some(offer) if offer.asker >= count => return None,
                offer => offer.map(|offer| (offer.target.0, offer.asker)),
            };
            contacts.push(BundleContact {
                name: name(contact.name.as_str())?,
                keys: keys(contact.keys),
                current: contact.current.0,
                spent: keys(contact.spent),
                trust: contact.trust.into(),
                offered,
            });
        }
        addresses.push(BundleAddress {
            name: name(address.name.as_str())?,
            identity,
            contacts,
            cuts: address
                .cuts
                .0
                .into_iter()
                .map(|cut| (cut.key.0, cut.state.into()))
                .collect(),
        });
    }
    Some(Bundle { addresses })
}
