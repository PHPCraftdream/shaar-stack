//! The contact requests of one address: the bounded rows of unknown data peer keys, each
//! with its first local time in milliseconds.
//!
//! Requests are on for every address by default, including an imported one. The switch off
//! keeps the rows; a row is never refreshed or evicted: a refusal, acceptance, a change that
//! makes its key known here, or the removal of its address takes it away. The gate refuses
//! a key the model already knows and any key another address knows to be on the move: the
//! rotation facts the model holds decide, not the journal switch.

use std::collections::{BTreeMap, BTreeSet};

use shaar::PeerKey;

use super::{Address, AddressId, Model, ModelError, Offered, ensure};
use super::{Change, Contact, DisplayName, MAX_CONTACTS_PER_ADDRESS};
use crate::core::contacts::{ContactId, ContactPhase, ConversationId, TrustState};

/// Which contacts hold a key as one of their keys, spent or not, and which contacts
/// offer it. Maintained on every change, so a knock looks the holders up instead of
/// scanning the contact collection. Several contacts may offer one target key, so the
/// offered side keeps a set per key and a removal takes one offer without losing the
/// others.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct KeyIndex {
    /// The contacts that hold the key, by key.
    holders: BTreeMap<PeerKey, BTreeSet<ContactId>>,
    /// The contacts that offer the key, by the offered target.
    offers: BTreeMap<PeerKey, BTreeSet<ContactId>>,
}

impl KeyIndex {
    pub(crate) fn add_holder(&mut self, key: PeerKey, contact: ContactId) {
        self.holders.entry(key).or_default().insert(contact);
    }

    pub(crate) fn remove_holder(&mut self, key: PeerKey, contact: ContactId) {
        if let Some(ids) = self.holders.get_mut(&key) {
            ids.remove(&contact);
            if ids.is_empty() {
                self.holders.remove(&key);
            }
        }
    }

    pub(crate) fn remove_contact(
        &mut self,
        contact: ContactId,
        keys: &[PeerKey],
        offered: Option<Offered>,
    ) {
        for key in keys {
            self.remove_holder(*key, contact);
        }
        if let Some(offered) = offered {
            self.remove_offer(offered.target, contact);
        }
    }

    /// Drops one contact from the offerers of `key`, dropping the key when it was the
    /// last one.
    fn remove_offer(&mut self, key: PeerKey, contact: ContactId) {
        if let Some(ids) = self.offers.get_mut(&key) {
            ids.remove(&contact);
            if ids.is_empty() {
                self.offers.remove(&key);
            }
        }
    }

    pub(crate) fn set_offer(
        &mut self,
        contact: ContactId,
        previous: Option<Offered>,
        offered: Option<Offered>,
    ) {
        if let Some(previous) = previous {
            self.remove_offer(previous.target, contact);
        }
        if let Some(offered) = offered {
            self.offers
                .entry(offered.target)
                .or_default()
                .insert(contact);
        }
    }

    /// Every contact that holds or offers `key`, each once.
    pub(crate) fn touching(&self, key: PeerKey) -> impl Iterator<Item = ContactId> + '_ {
        let holding = self.holders.get(&key);
        holding.into_iter().flatten().copied().chain(
            self.offers
                .get(&key)
                .into_iter()
                .flatten()
                .filter(move |contact| holding.is_none_or(|ids| !ids.contains(*contact)))
                .copied(),
        )
    }
}

/// Most distinct request keys one address keeps.
pub const MAX_REQUESTS_PER_ADDRESS: usize = 32;

/// One request row: the unknown key, the address it knocked on and its first local time in
/// milliseconds. No payload, no refresh, no eviction.
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub struct RequestRow {
    /// The address the key knocked on.
    pub address: AddressId,
    /// The authenticated unknown data peer key.
    pub key: PeerKey,
    /// The first local time the key was seen, in milliseconds.
    pub first: u64,
}

/// The switch and the rows of one address. Rows ascend by key.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AddressRequests {
    on: bool,
    rows: BTreeMap<PeerKey, u64>,
}

impl AddressRequests {
    /// On, with no rows: the state of every new and imported address.
    pub fn on() -> Self {
        Self {
            on: true,
            rows: BTreeMap::new(),
        }
    }

    /// Whether knocks are recorded.
    pub fn is_on(&self) -> bool {
        self.on
    }

    /// Sets the switch; the rows stay.
    pub(crate) fn set_on(&mut self, on: bool) {
        self.on = on;
    }

    /// How many rows the address keeps.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether the address keeps no row.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// The first local time of `key`, if a row holds it.
    pub fn first(&self, key: PeerKey) -> Option<u64> {
        self.rows.get(&key).copied()
    }

    /// The rows, ascending by key.
    pub fn rows(&self) -> impl Iterator<Item = (PeerKey, u64)> + '_ {
        self.rows.iter().map(|(&key, &first)| (key, first))
    }

    /// Records `key` with `first`; the first time wins.
    pub(crate) fn record(&mut self, key: PeerKey, first: u64) {
        self.rows.entry(key).or_insert(first);
    }

    /// Takes the row of `key`, if any.
    pub(crate) fn take(&mut self, key: PeerKey) -> Option<u64> {
        self.rows.remove(&key)
    }

    /// The rows of this address, with its id, ascending by key.
    pub(crate) fn with_address(&self, address: AddressId) -> impl Iterator<Item = RequestRow> + '_ {
        self.rows.iter().map(move |(&key, &first)| RequestRow {
            address,
            key,
            first,
        })
    }
}

impl Model {
    pub(crate) fn check_key_index(&self) -> Result<(), ModelError> {
        let mut expected = KeyIndex::default();
        for contact in self.raw_contacts() {
            for &key in contact.keys().keys() {
                expected.add_holder(key, contact.id());
            }
            expected.set_offer(contact.id(), None, contact.offered());
        }
        ensure(
            self.key_index == expected,
            ModelError::Invariant("request key index disagrees with contacts"),
        )
    }

    pub(super) fn accept_request(
        &mut self,
        contact: ContactId,
        conversation: ConversationId,
        address: AddressId,
        name: DisplayName,
        key: PeerKey,
    ) -> Result<Vec<Change>, ModelError> {
        let held = self
            .address(address)
            .ok_or(ModelError::UnknownAddress(address))?;
        ensure(
            held.requests.first(key).is_some(),
            ModelError::RequestUnknown,
        )?;
        ensure(
            !self.contacts.contains_key(&contact),
            ModelError::DuplicateContactId(contact),
        )?;
        ensure(
            !self
                .contacts
                .values()
                .any(|c| c.conversation() == conversation),
            ModelError::DuplicateConversation(conversation),
        )?;
        ensure(
            self.contacts_of(address).count() < MAX_CONTACTS_PER_ADDRESS,
            ModelError::TooManyContacts,
        )?;
        ensure(!self.is_own_key(key), ModelError::OwnKey)?;
        ensure(
            !self.contacts_of(address).any(|c| c.keys().contains(key)),
            ModelError::DuplicateKey,
        )?;
        // Revalidated even though the row exists: a row never outlives the facts
        // it was knocked under, and the acceptance refuses what the gate refuses.
        self.request_admissible(address, key)?;
        // Whole or not at all: the accepted contact and the row removal go
        // together, and a refusal above leaves the request.
        let mut added = Contact::new(contact, conversation, address, name, key);
        // An accepted request is a contact from the start: the same trust a
        // typed contact gets with its add, saved in the same frame.
        added.set_trust(TrustState::Accepted);
        self.key_index.add_holder(key, contact);
        self.contacts.insert(contact, added);
        self.address_mut(address)?.requests.take(key);
        Ok(vec![
            Change::ContactAdded { contact },
            Change::RequestRemoved { address, key },
        ])
    }

    /// Whether requests are on for `address`.
    pub fn requests_on(&self, address: AddressId) -> Result<bool, ModelError> {
        Ok(self
            .address(address)
            .ok_or(ModelError::UnknownAddress(address))?
            .requests
            .is_on())
    }

    /// The request rows of `address`, ascending by key.
    pub fn requests_of(
        &self,
        address: AddressId,
    ) -> Result<impl Iterator<Item = RequestRow> + '_, ModelError> {
        if self.address(address).is_none() {
            return Err(ModelError::UnknownAddress(address));
        }
        Ok(self
            .addresses
            .get(&address)
            .into_iter()
            .flat_map(move |held| held.requests.with_address(address)))
    }

    /// Duplicate knocks still have to pass the current rotation rules. A redirect
    /// temporarily blocks the key without removing its original row.
    ///
    /// Refused are the own address keys, the keys of any contact of the address (a local
    /// contact, blocked or not), its cut keys, the spent keys of its contacts and the keys
    /// its contacts offer. A key that only a contact of another address holds or offers is
    /// an ordinary request here; a key of a contact known to be on the move is refused:
    /// the rotation facts the model holds decide, not whether a journal was begun.
    pub fn request_gate(&self, address: AddressId, key: PeerKey) -> Result<(), ModelError> {
        let held = self
            .address(address)
            .ok_or(ModelError::UnknownAddress(address))?;
        ensure(held.requests.is_on(), ModelError::RequestsOff)?;
        self.request_admissible(address, key)
    }

    /// The known-key rules without the switch: shared by the
    /// gate and by an acceptance, which revalidates them even though its row exists.
    pub(crate) fn request_admissible(
        &self,
        address: AddressId,
        key: PeerKey,
    ) -> Result<(), ModelError> {
        ensure(!self.is_own_key(key), ModelError::RequestKnown)?;
        let mut known_here = self.is_cut(address, key);
        let mut known_elsewhere = false;
        let mut rotating_elsewhere = false;
        for id in self.key_index.touching(key) {
            let Some(contact) = self.raw_contact(id) else {
                continue;
            };
            if contact.address() == address {
                known_here = true;
            } else {
                known_elsewhere = true;
                rotating_elsewhere |= contact.phase() == ContactPhase::Redirecting;
            }
        }
        ensure(!known_here, ModelError::RequestKnown)?;
        if known_elsewhere {
            // The facts decide, whether or not a journal was begun: a key that a contact
            // elsewhere holds while on the move is refused, any other stays ordinary.
            ensure(!rotating_elsewhere, ModelError::RequestAmbiguous)?;
        }
        Ok(())
    }

    /// Whether `key` is known locally on `address`: an own key, a cut key, a key or spent
    /// key of one of its contacts, or a key one of its contacts offers.
    pub(crate) fn request_key_taken(&self, address: AddressId, key: PeerKey) -> bool {
        self.is_own_key(key)
            || self.is_cut(address, key)
            || self.key_index.touching(key).any(|id| {
                self.raw_contact(id)
                    .is_some_and(|contact| contact.address() == address)
            })
    }

    /// Takes every row that a change made known locally, the local record winning over the
    /// knock. [`Model::apply`] runs it after every command that can change which keys the
    /// model knows locally, the cuts included, so that no row outlives the facts it was
    /// accepted under; a knock, the switch, an acceptance and the other knowledge-neutral
    /// commands skip the walk.
    pub(crate) fn reconcile_requests(&mut self) {
        let mut taken: Vec<(AddressId, PeerKey)> = Vec::new();
        for (&address, held) in &self.addresses {
            for (key, _) in held.requests.rows() {
                if self.request_key_taken(address, key) {
                    taken.push((address, key));
                }
            }
        }
        for (address, key) in taken {
            if let Some(held) = self.addresses.get_mut(&address) {
                held.requests.take(key);
            }
        }
    }

    /// Restores one row of a snapshot, without the gate: what was saved comes back.
    pub(crate) fn restore_request(&mut self, row: RequestRow) -> Result<(), ModelError> {
        ensure(!self.is_own_key(row.key), ModelError::OwnKey)?;
        let held = self
            .addresses
            .get_mut(&row.address)
            .ok_or(ModelError::UnknownAddress(row.address))?;
        ensure(
            held.requests.first(row.key).is_none(),
            ModelError::Invariant("an address repeats a request key"),
        )?;
        ensure(
            held.requests.len() < MAX_REQUESTS_PER_ADDRESS,
            ModelError::TooManyRequests,
        )?;
        held.requests.record(row.key, row.first);
        Ok(())
    }

    /// The rows of every address, ascending by address and then key.
    pub(crate) fn all_requests(&self) -> impl Iterator<Item = RequestRow> + '_ {
        let ids = self.addresses().map(Address::id).collect::<Vec<_>>();
        ids.into_iter()
            .flat_map(move |address| self.requests_of(address).into_iter().flatten())
    }
}
