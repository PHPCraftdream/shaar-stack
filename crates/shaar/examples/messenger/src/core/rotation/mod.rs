//! The pure rules of a key change on the messenger side: what the model and the SDK's
//! `Rotator` still have to do, whom each host admits, whether a contact is followed to an
//! offered key, and the room a new rotation needs. No I/O, clock or SDK call.
//!
//! A cut is marked in the model before the `Rotator` is asked for it (see
//! `Command::CutKey`), so a lost or older journal file admits nobody the user cut.
//!
//! The SDK's view cannot be built outside the SDK, so the rules read [`RotationFacts`],
//! which the caller copies from it. A key names a contact on the source of its rotation.

mod admit;
mod follow;
mod reconcile;
#[cfg(test)]
mod tests;

pub use admit::Admission;
pub use follow::{KeysFull, TargetRefusal, check_target, key_to_evict};
pub use reconcile::{Call, MoveRefusal, Refused, Steps, reconcile};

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
    /// The window has ended: `window_end` is not ahead of the caller's clock.
    pub lapsed: bool,
    /// The groups.
    pub groups: Vec<GroupFacts>,
}

impl RotationFacts {
    /// Something is planned, or an offer is open.
    pub fn unfinished(&self) -> bool {
        let mut entries = self.groups.iter().flat_map(|group| &group.contacts);
        entries.any(|&(_, progress)| progress.is_pending())
    }

    /// Planned and past the window: the SDK neither offers nor closes such an entry, and
    /// holds its key as busy until it is cancelled.
    fn never_offered(&self, progress: Progress) -> bool {
        self.lapsed && progress == Progress::Planned
    }
}

/// Whether `groups` new addresses still fit: with the `live` ones (starting, up or stopping)
/// under `live_limit`, and with all of the model's under [`MAX_ADDRESSES`].
pub fn has_room(model: &Model, live: usize, live_limit: usize, groups: usize) -> bool {
    live.saturating_add(groups) <= live_limit
        && model.addresses().count().saturating_add(groups) <= MAX_ADDRESSES
}

/// Each contact record by each key it holds and its address; an address repeats no key.
struct Records<'a>(BTreeMap<(PeerKey, AddressId), &'a Contact>);

impl<'a> Records<'a> {
    fn of(model: &'a Model) -> Self {
        let entries = model.raw_contacts().flat_map(|contact| {
            let keys = contact.keys().keys().iter();
            keys.map(move |key| ((*key, contact.address()), contact))
        });
        Self(entries.collect())
    }

    fn get(&self, address: AddressId, key: PeerKey) -> Option<&'a Contact> {
        self.0.get(&(key, address)).copied()
    }

    /// The records of every address that hold `key`.
    fn holding(&self, key: PeerKey) -> impl Iterator<Item = &'a Contact> {
        let all = (key, AddressId::new(0))..=(key, AddressId::new(u64::MAX));
        self.0.range(all).map(|(_, &contact)| contact)
    }
}

/// The address of each own key.
fn own_addresses(model: &Model) -> BTreeMap<PeerKey, AddressId> {
    model
        .addresses()
        .map(|address| (address.key(), address.id()))
        .collect()
}
