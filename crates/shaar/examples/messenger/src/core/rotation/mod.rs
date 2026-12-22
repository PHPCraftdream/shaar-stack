//! The pure rules of a key change on the messenger side: what the model and the SDK's
//! `Rotator` still have to do, whom each host admits, whether a contact is followed to an
//! offered key, and the room a new rotation needs. No I/O, clock or SDK call.
//!
//! The SDK's view cannot be built outside the SDK, so the rules read [`RotationFacts`],
//! which the caller copies from it. A key names a contact on the source of its rotation.

mod admit;
mod follow;
mod reconcile;
#[cfg(test)]
mod tests;

pub use admit::admitted;
pub use follow::{KeysFull, TargetRefusal, check_target, key_to_evict};
pub use reconcile::{Call, Steps, reconcile};

use std::collections::BTreeMap;

use shaar::PeerKey;

use super::contacts::Contact;
use super::state::{AddressId, MAX_ADDRESSES, Model};

/// The SDK's identifier of one rotation.
pub type RotationId = [u8; 16];

/// Where one contact of a rotation stands, as the SDK's `ContactProgress` says it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    Planned,
    Offered,
    WindowClosed,
    Moved,
    Cancelled,
    Cut,
    MovedCut,
}

impl Progress {
    /// Not offered yet, or an open offer.
    fn is_pending(self) -> bool {
        matches!(self, Self::Planned | Self::Offered)
    }

    /// The contact accepted the move.
    fn is_moved(self) -> bool {
        matches!(self, Self::Moved | Self::MovedCut)
    }
}

/// One group of a rotation: the contacts that move to one key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupFacts {
    /// The new key, once offered or when the plan named it.
    pub target: Option<PeerKey>,
    /// The contacts, each by the key the plan named.
    pub contacts: Vec<(PeerKey, Progress)>,
}

/// One rotation of the SDK's view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RotationFacts {
    /// The SDK's id.
    pub id: RotationId,
    /// The key the contacts move away from.
    pub source: PeerKey,
    /// The groups.
    pub groups: Vec<GroupFacts>,
}

/// Whether `groups` new addresses still fit: with the `live` ones (starting, up or stopping)
/// under `live_limit`, and with all of the model's under [`MAX_ADDRESSES`].
pub fn has_room(model: &Model, live: usize, live_limit: usize, groups: usize) -> bool {
    live.saturating_add(groups) <= live_limit
        && model.addresses().count().saturating_add(groups) <= MAX_ADDRESSES
}

/// Each contact record by its address and each key it holds; an address repeats no key.
struct Records<'a>(BTreeMap<(AddressId, PeerKey), &'a Contact>);

impl<'a> Records<'a> {
    fn of(model: &'a Model) -> Self {
        let entries = model.raw_contacts().flat_map(|contact| {
            let keys = contact.keys().keys().iter();
            keys.map(move |key| ((contact.address(), *key), contact))
        });
        Self(entries.collect())
    }

    fn get(&self, address: AddressId, key: PeerKey) -> Option<&'a Contact> {
        self.0.get(&(address, key)).copied()
    }
}

/// The address of each own key.
fn own_addresses(model: &Model) -> BTreeMap<PeerKey, AddressId> {
    model
        .addresses()
        .map(|address| (address.key(), address.id()))
        .collect()
}
