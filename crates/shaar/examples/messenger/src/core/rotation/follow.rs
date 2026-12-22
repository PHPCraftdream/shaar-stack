//! The asked side: whether the own record of a contact may take the key it offers.

use std::collections::BTreeSet;
use std::fmt;

use shaar::PeerKey;

use super::{Progress, RotationFacts};
use crate::core::contacts::Contact;
use crate::core::state::Model;

/// Why an offered key is not followed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TargetRefusal {
    /// The key is the one of an own address.
    OwnKey,
    /// A record holds the key and not the old one: it is another contact's.
    OtherContact,
}

impl fmt::Display for TargetRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::OwnKey => "the offered key is an own address key",
            Self::OtherContact => "the offered key belongs to another contact",
        })
    }
}

impl std::error::Error for TargetRefusal {}

/// Whether a contact known by `old` may be followed to `target`; records of every address
/// count.
pub fn check_target(model: &Model, old: PeerKey, target: PeerKey) -> Result<(), TargetRefusal> {
    if model.addresses().any(|address| address.key() == target) {
        return Err(TargetRefusal::OwnKey);
    }
    let taken = model
        .raw_contacts()
        .any(|record| record.keys().contains(target) && !record.keys().contains(old));
    if taken {
        return Err(TargetRefusal::OtherContact);
    }
    Ok(())
}

/// Every key of a full record is in use, so none can make room.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeysFull;

impl fmt::Display for KeysFull {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("no key of the contact can make room for a new one")
    }
}

impl std::error::Error for KeysFull {}

/// The key to remove before `new` is added to `record`, if any: the record is full, and this
/// is its oldest key that is neither current, nor `old`, nor named by a rotation that still
/// reads it (planned, offered, moved or cut).
pub fn key_to_evict(
    model: &Model,
    rotations: &[RotationFacts],
    record: &Contact,
    old: PeerKey,
    new: PeerKey,
) -> Result<Option<PeerKey>, KeysFull> {
    let keys = record.keys();
    if keys.contains(new) || keys.key_count() < model.key_limit() {
        return Ok(None);
    }
    let named: BTreeSet<PeerKey> = rotations
        .iter()
        .flat_map(|rotation| &rotation.groups)
        .flat_map(|group| &group.contacts)
        .filter(|(_, progress)| !matches!(progress, Progress::WindowClosed | Progress::Cancelled))
        .map(|&(key, _)| key)
        .collect();
    keys.keys()
        .iter()
        .copied()
        .find(|key| *key != keys.current() && *key != old && !named.contains(key))
        .map(Some)
        .ok_or(KeysFull)
}
