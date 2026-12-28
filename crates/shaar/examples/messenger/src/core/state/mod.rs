//! The in-memory application model: local addresses, their contacts and pure transitions.
//!
//! The model is a plain value: it reads no clock and no randomness and performs no I/O.
//! Every change goes through [`Model::apply`], which validates a command completely before
//! mutating anything, so a refused command leaves the model unchanged. The invariant check
//! and the snapshot conversion live in the contact module. A snapshot carries public keys
//! and key-store labels only, never a seed. The command and change sets live in `command`,
//! the refusals in `error`, the cut marks in `cuts`.

mod command;
mod cuts;
mod error;
mod import;
mod keys;
mod requests;

pub use command::{Change, Command};
pub use cuts::{CutMark, CutState, MAX_CUT_MARKS};
pub use error::ModelError;
pub(crate) use error::ensure;
pub use import::{
    Bundle, BundleAddress, BundleContact, ImportError, Merged, NextIds, bundle_of, merge,
};
pub use keys::{ContactKeys, ContactKeysError, Offered};
pub use requests::{AddressRequests, MAX_REQUESTS_PER_ADDRESS, RequestRow};

use std::collections::BTreeMap;

use shaar::{PeerKey, ServingState};

use super::contacts::{
    Contact, ContactId, ContactPhase, ContactSnapshot, DEFAULT_KEY_LIMIT, KeyLabel,
    MAX_CONTACTS_PER_ADDRESS, MAX_KEYS_PER_CONTACT, TrustState,
};
use super::{DisplayName, Language};

/// Most addresses one model may hold.
pub const MAX_ADDRESSES: usize = 32;
/// Version of the snapshot layout; a snapshot of another version is refused.
pub const SNAPSHOT_VERSION: u16 = 1;

/// Stable identifier of one local address, chosen by the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub struct AddressId(u64);

impl AddressId {
    /// Wraps a raw identifier value.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// The raw identifier value.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// The run state the user wants for one address.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RunState {
    /// The address should serve.
    Running,
    /// The address stays up, closes admission and publishes nothing.
    Paused,
    /// The address should be down.
    Stopped,
}

/// One local address.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Address {
    id: AddressId,
    label: DisplayName,
    key: PeerKey,
    key_label: KeyLabel,
    wanted: RunState,
    serving: ServingState,
    requests: AddressRequests,
}

impl Address {
    fn new(id: AddressId, label: DisplayName, key: PeerKey, key_label: KeyLabel) -> Self {
        Self {
            id,
            label,
            key,
            key_label,
            wanted: RunState::Stopped,
            serving: ServingState::Stopped,
            requests: AddressRequests::on(),
        }
    }

    /// The stable address id.
    pub fn id(&self) -> AddressId {
        self.id
    }

    /// The display label; labels need not be unique.
    pub fn label(&self) -> &DisplayName {
        &self.label
    }

    /// The public key of the address.
    pub fn key(&self) -> PeerKey {
        self.key
    }

    /// The key-store label of the address; unique among addresses.
    pub fn key_label(&self) -> &KeyLabel {
        &self.key_label
    }

    /// The run state the user wants.
    pub fn wanted(&self) -> RunState {
        self.wanted
    }

    /// The serving state last observed from the address's Server.
    pub fn serving(&self) -> ServingState {
        self.serving
    }

    /// The request switch and rows of the address.
    pub fn requests(&self) -> &AddressRequests {
        &self.requests
    }
}

/// The whole in-memory model: every local address and every contact.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Model {
    addresses: BTreeMap<AddressId, Address>,
    contacts: BTreeMap<ContactId, Contact>,
    key_limit: usize,
    cuts: BTreeMap<cuts::CutPlace, CutState>,
    /// Which contact holds or offers which key, kept in step with every change so that a
    /// knock looks its holders up instead of scanning the contact collection.
    key_index: requests::KeyIndex,
    rotations_expected: bool,
    router_mapping: bool,
    language: Option<Language>,
}

impl Model {
    /// An empty model with no addresses, no contacts and the default key limit.
    pub fn empty() -> Self {
        Self {
            addresses: BTreeMap::new(),
            contacts: BTreeMap::new(),
            key_limit: DEFAULT_KEY_LIMIT,
            cuts: BTreeMap::new(),
            key_index: requests::KeyIndex::default(),
            rotations_expected: false,
            router_mapping: false,
            language: None,
        }
    }

    /// Most public keys one contact may hold in this model.
    pub fn key_limit(&self) -> usize {
        self.key_limit
    }

    /// Whether a started address asks the home router to open a port; off by default.
    pub fn router_mapping(&self) -> bool {
        self.router_mapping
    }

    /// The language the user chose; `None` leaves it to the page.
    pub fn language(&self) -> Option<Language> {
        self.language
    }

    /// Every address, in ascending [`AddressId`] order.
    pub fn addresses(&self) -> impl Iterator<Item = &Address> {
        self.addresses.values()
    }

    /// The address with `id`, if any.
    pub fn address(&self, id: AddressId) -> Option<&Address> {
        self.addresses.get(&id)
    }

    /// The contact with `id` for the contact module.
    pub(crate) fn raw_contact(&self, id: ContactId) -> Option<&Contact> {
        self.contacts.get(&id)
    }

    /// Every contact in ascending [`ContactId`] order for the contact module.
    pub(crate) fn raw_contacts(&self) -> impl Iterator<Item = &Contact> {
        self.contacts.values()
    }

    fn address_mut(&mut self, id: AddressId) -> Result<&mut Address, ModelError> {
        self.addresses
            .get_mut(&id)
            .ok_or(ModelError::UnknownAddress(id))
    }

    fn contact_ref(&self, id: ContactId) -> Result<&Contact, ModelError> {
        self.raw_contact(id).ok_or(ModelError::UnknownContact(id))
    }

    fn contact_mut(&mut self, id: ContactId) -> Result<&mut Contact, ModelError> {
        self.contacts
            .get_mut(&id)
            .ok_or(ModelError::UnknownContact(id))
    }

    fn is_own_key(&self, key: PeerKey) -> bool {
        self.addresses.values().any(|address| address.key == key)
    }

    /// Puts the spent keys of a snapshot back on a restored contact.
    pub(crate) fn restore_spent(
        &mut self,
        contact: ContactId,
        spent: Vec<PeerKey>,
    ) -> Result<(), ModelError> {
        self.contact_mut(contact)?.keys_mut().restore_spent(spent)?;
        Ok(())
    }

    /// Applies one command to the model.
    ///
    /// Pure: the same command on the same model always yields the same changes, and a
    /// refused command leaves the model unchanged. A command that changes nothing yields no
    /// changes. [`Command::RemoveAddress`] repoints the saved offer of every surviving
    /// contact that named the removed address as the one that asked to the contact's own
    /// address, emitting one [`Change::ContactOffered`] per repointed contact in ascending
    /// [`ContactId`] order, then one [`Change::ContactRemoved`] per removed contact in
    /// ascending [`ContactId`] order and then [`Change::AddressRemoved`]; acceptance
    /// emits the contact addition and then the request removal. Each command checks its rules in a fixed order
    /// and returns the first failure.
    ///
    /// After every applied command that can change which keys the model knows, request rows
    /// whose key became known locally are taken away, the cuts included. Other commands need no reconciliation.
    pub fn apply(&mut self, command: Command) -> Result<Vec<Change>, ModelError> {
        let keys_may_change = touches_known_keys(&command);
        let changes = self.apply_checked(command)?;
        // Only after a command that can change which keys the model knows: a knock or a
        // switch cannot make a row's key known, so the rows stay as they are.
        if keys_may_change {
            self.reconcile_requests();
        }
        Ok(changes)
    }

    /// Validates one command completely and mutates only when it holds.
    fn apply_checked(&mut self, command: Command) -> Result<Vec<Change>, ModelError> {
        match command {
            Command::AddAddress {
                id,
                label,
                key,
                key_label,
            } => {
                ensure(
                    self.addresses.len() < MAX_ADDRESSES,
                    ModelError::TooManyAddresses,
                )?;
                ensure(
                    !self.addresses.contains_key(&id),
                    ModelError::DuplicateAddressId(id),
                )?;
                ensure(!self.is_own_key(key), ModelError::DuplicateAddressKey)?;
                ensure(
                    !self
                        .addresses
                        .values()
                        .any(|own| own.key_label == key_label),
                    ModelError::DuplicateKeyLabel,
                )?;
                ensure(
                    !self
                        .contacts
                        .values()
                        .any(|contact| contact.keys().contains(key)),
                    ModelError::OwnKey,
                )?;
                self.addresses
                    .insert(id, Address::new(id, label, key, key_label));
                Ok(vec![Change::AddressAdded { address: id }])
            }
            Command::RenameAddress { address, label } => {
                let current = self.address_mut(address)?;
                if current.label == label {
                    return Ok(Vec::new());
                }
                current.label = label;
                Ok(vec![Change::AddressRenamed { address }])
            }
            Command::SetWanted { address, wanted } => {
                let current = self.address_mut(address)?;
                if current.wanted == wanted {
                    return Ok(Vec::new());
                }
                current.wanted = wanted;
                Ok(vec![Change::AddressWanted { address, wanted }])
            }
            Command::ObserveServing { address, serving } => {
                let current = self.address_mut(address)?;
                if current.serving == serving {
                    return Ok(Vec::new());
                }
                current.serving = serving;
                Ok(vec![Change::AddressServing { address, serving }])
            }
            Command::RemoveAddress { address } => {
                let current = self.address_mut(address)?;
                if current.wanted != RunState::Stopped || current.serving != ServingState::Stopped {
                    return Err(ModelError::AddressLive);
                }
                let removed: Vec<ContactId> = self.contacts_of(address).map(Contact::id).collect();
                let mut changes = Vec::new();
                for (&contact, held) in &mut self.contacts {
                    if held.address() == address {
                        continue;
                    }
                    if let Some(offered) = held.offered().filter(|offered| offered.asker == address)
                    {
                        held.set_offered(Some(Offered {
                            asker: held.address(),
                            ..offered
                        }));
                        changes.push(Change::ContactOffered { contact });
                    }
                }
                changes.reserve(removed.len() + 1);
                for contact in removed {
                    if let Some(held) = self.contacts.remove(&contact) {
                        self.key_index.remove_contact(
                            held.id(),
                            held.keys().keys(),
                            held.offered(),
                        );
                    }
                    changes.push(Change::ContactRemoved { contact });
                }
                self.addresses.remove(&address);
                self.cuts.retain(|&(_, from), _| from != address);
                changes.push(Change::AddressRemoved { address });
                Ok(changes)
            }
            Command::AddContact {
                id,
                address,
                conversation,
                name,
                key,
            } => {
                ensure(
                    self.addresses.contains_key(&address),
                    ModelError::UnknownAddress(address),
                )?;
                ensure(
                    !self.contacts.contains_key(&id),
                    ModelError::DuplicateContactId(id),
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
                let contact = Contact::new(id, conversation, address, name, key);
                self.key_index.add_holder(key, id);
                self.contacts.insert(id, contact);
                Ok(vec![Change::ContactAdded { contact: id }])
            }
            Command::RenameContact { contact, name } => {
                let current = self.contact_mut(contact)?;
                if current.name() == &name {
                    return Ok(Vec::new());
                }
                current.rename(name);
                Ok(vec![Change::ContactRenamed { contact }])
            }
            Command::SetRequests { address, on } => {
                let current = self.address_mut(address)?;
                if current.requests.is_on() == on {
                    return Ok(Vec::new());
                }
                // Off retains the rows; they come back with the switch.
                current.requests.set_on(on);
                Ok(vec![Change::RequestsSwitch { address, on }])
            }
            Command::ObserveRequest {
                address,
                key,
                first,
            } => {
                self.request_gate(address, key)?;
                let current = self.address_mut(address)?;
                if current.requests.first(key).is_some() {
                    // First local time only: no refresh, no second change.
                    return Ok(Vec::new());
                }
                ensure(
                    current.requests.len() < MAX_REQUESTS_PER_ADDRESS,
                    ModelError::TooManyRequests,
                )?;
                current.requests.record(key, first);
                Ok(vec![Change::RequestLogged { address, key }])
            }
            Command::RefuseRequest { address, key } => {
                self.address_mut(address)?
                    .requests
                    .take(key)
                    .ok_or(ModelError::RequestUnknown)?;
                Ok(vec![Change::RequestRemoved { address, key }])
            }
            Command::AcceptRequest {
                contact,
                conversation,
                address,
                name,
                key,
            } => self.accept_request(contact, conversation, address, name, key),
            Command::RemoveContact { contact } => {
                ensure(
                    self.contact_ref(contact)?.phase() == ContactPhase::Active,
                    ModelError::PhaseConflict(contact),
                )?;
                if let Some(held) = self.contacts.remove(&contact) {
                    self.key_index
                        .remove_contact(held.id(), held.keys().keys(), held.offered());
                }
                Ok(vec![Change::ContactRemoved { contact }])
            }
            Command::SetTrust { contact, trust } => {
                let current = self.contact_ref(contact)?;
                ensure(
                    current.phase() == ContactPhase::Active,
                    ModelError::PhaseConflict(contact),
                )?;
                let from = current.trust();
                if from == trust {
                    return Ok(Vec::new());
                }
                ensure(
                    trust != TrustState::Pending,
                    ModelError::InvalidTrust { from, to: trust },
                )?;
                self.contact_mut(contact)?.set_trust(trust);
                Ok(vec![Change::ContactTrust { contact, trust }])
            }
            Command::AddKey { contact, key } => {
                let found = self.contact_ref(contact)?;
                ensure(!self.is_own_key(key), ModelError::OwnKey)?;
                let address = found.address();
                let repeated = self.contacts.values().any(|other| {
                    other.id() != contact
                        && other.address() == address
                        && other.keys().contains(key)
                });
                ensure(!repeated, ModelError::DuplicateKey)?;
                let limit = self.key_limit;
                let cut = self.following(self.contact_ref(contact)?.keys().keys(), key);
                self.room_for(&cut)?;
                self.contact_mut(contact)?.keys_mut().add(key, limit)?;
                self.key_index.add_holder(key, contact);
                self.mark(cut, CutState::Cut)?;
                Ok(vec![Change::ContactKeyAdded { contact, key }])
            }
            Command::RemoveKey { contact, key } => {
                self.contact_mut(contact)?.keys_mut().remove(key)?;
                self.key_index.remove_holder(key, contact);
                Ok(vec![Change::ContactKeyRemoved { contact, key }])
            }
            Command::SpendKeys { contact } => {
                let changed = self.contact_mut(contact)?.keys_mut().spend_others();
                let change = Change::ContactKeysSpent { contact };
                Ok(changed.then_some(change).into_iter().collect())
            }
            Command::SetOffered { contact, offered } => {
                let own = self.contact_ref(contact)?.address();
                let previous = self.contact_ref(contact)?.offered();
                // Older snapshots may name an asker that is no longer present.
                let offered = offered.map(|offered| {
                    if self.addresses.contains_key(&offered.asker) {
                        offered
                    } else {
                        Offered {
                            asker: own,
                            ..offered
                        }
                    }
                });
                if self.contact_ref(contact)?.offered() == offered {
                    return Ok(Vec::new());
                }
                let own_key = offered.is_some_and(|offered| self.is_own_key(offered.target));
                ensure(!own_key, ModelError::OwnKey)?;
                self.contact_mut(contact)?.set_offered(offered);
                self.key_index.set_offer(contact, previous, offered);
                Ok(vec![Change::ContactOffered { contact }])
            }
            Command::CutKey { address, key } => {
                self.address_mut(address)?;
                let changed = self.mark(self.covered(address, key), CutState::Cut)?;
                let change = Change::CutMarked { address };
                Ok(changed.then_some(change).into_iter().collect())
            }
            Command::LetBack { address, key } => {
                self.address_mut(address)?;
                let changed = self.mark(self.covered(address, key), CutState::LetBack)?;
                let change = Change::CutLifted { address };
                Ok(changed.then_some(change).into_iter().collect())
            }
            Command::ExpectRotations => {
                if self.rotations_expected {
                    return Ok(Vec::new());
                }
                self.rotations_expected = true;
                Ok(vec![Change::RotationsExpected])
            }
            Command::SetRouterMapping { on } => {
                if self.router_mapping == on {
                    return Ok(Vec::new());
                }
                self.router_mapping = on;
                Ok(vec![Change::RouterMapping { on }])
            }
            Command::SetLanguage { language } => {
                if self.language == Some(language) {
                    return Ok(Vec::new());
                }
                self.language = Some(language);
                Ok(vec![Change::Language { language }])
            }
            Command::SetKeyLimit { limit } => {
                ensure(
                    (1..=MAX_KEYS_PER_CONTACT).contains(&limit),
                    ModelError::InvalidKeyLimit,
                )?;
                if self.key_limit == limit {
                    return Ok(Vec::new());
                }
                ensure(
                    self.contacts
                        .values()
                        .all(|contact| contact.keys().key_count() <= limit),
                    ModelError::TooManyKeys,
                )?;
                self.key_limit = limit;
                Ok(vec![Change::KeyLimit { limit }])
            }
            Command::SetCurrentKey { contact, key } => {
                let found = self.contact_ref(contact)?;
                ensure(found.keys().contains(key), ModelError::UnknownKey)?;
                if found.keys().current() == key {
                    return Ok(Vec::new());
                }
                self.contact_mut(contact)?.keys_mut().set_current(key)?;
                Ok(vec![Change::ContactCurrentKey { contact, key }])
            }
            Command::BeginRedirect { contact } => {
                let found = self.contact_ref(contact)?;
                ensure(
                    found.trust() == TrustState::Accepted,
                    ModelError::ContactNotAccepted(contact),
                )?;
                ensure(
                    found.phase() == ContactPhase::Active,
                    ModelError::PhaseConflict(contact),
                )?;
                self.contact_mut(contact)?
                    .set_phase(ContactPhase::Redirecting);
                Ok(vec![Change::ContactPhase {
                    contact,
                    phase: ContactPhase::Redirecting,
                }])
            }
            Command::CancelRedirect { contact } => {
                let found = self.contact_ref(contact)?;
                ensure(
                    found.phase() == ContactPhase::Redirecting,
                    ModelError::PhaseConflict(contact),
                )?;
                self.contact_mut(contact)?.set_phase(ContactPhase::Active);
                Ok(vec![Change::ContactPhase {
                    contact,
                    phase: ContactPhase::Active,
                }])
            }
            Command::ConfirmRotation { contact, target } => {
                let found = self.contact_ref(contact)?;
                ensure(
                    self.addresses.contains_key(&target),
                    ModelError::UnknownAddress(target),
                )?;
                ensure(
                    found.phase() == ContactPhase::Redirecting,
                    ModelError::PhaseConflict(contact),
                )?;
                let from = found.address();
                ensure(target != from, ModelError::SameAddress)?;
                ensure(
                    self.contacts_of(target).count() < MAX_CONTACTS_PER_ADDRESS,
                    ModelError::TooManyContacts,
                )?;
                let keys = found.keys();
                let repeated = self
                    .contacts_of(target)
                    .any(|other| keys.keys().iter().any(|key| other.keys().contains(*key)));
                ensure(!repeated, ModelError::DuplicateKey)?;
                self.contact_mut(contact)?.move_to(target);
                Ok(vec![Change::ContactMoved {
                    contact,
                    from,
                    to: target,
                }])
            }
        }
    }
}

/// Whether the command can change which keys the model knows — its own keys, contact
/// keys, offered targets and cuts — and so which request rows stay admissible. Only these
/// run [`Model::reconcile_requests`] in [`Model::apply`].
fn touches_known_keys(command: &Command) -> bool {
    matches!(
        command,
        Command::AddAddress { .. }
            | Command::RemoveAddress { .. }
            | Command::AddContact { .. }
            | Command::AcceptRequest { .. }
            | Command::RemoveContact { .. }
            | Command::AddKey { .. }
            | Command::RemoveKey { .. }
            | Command::SpendKeys { .. }
            | Command::SetOffered { .. }
            | Command::CutKey { .. }
            | Command::LetBack { .. }
            | Command::ConfirmRotation { .. }
    )
}

/// One address in a [`Snapshot`], as a plain value with a public key and a key-store label
/// only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AddressSnapshot {
    /// The stable address id.
    pub id: AddressId,
    /// The display label.
    pub label: DisplayName,
    /// The public key of the address.
    pub key: PeerKey,
    /// The key-store label of the address.
    pub key_label: KeyLabel,
    /// The run state the user wants.
    pub wanted: RunState,
    /// Whether contact requests are on for the address; on by default.
    pub requests_on: bool,
}

/// A plain, secret-free snapshot of the model: public keys and key-store labels only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    /// The layout version; must equal [`SNAPSHOT_VERSION`].
    pub version: u16,
    /// Most public keys one contact may hold.
    pub key_limit: usize,
    /// Every address, in ascending id order.
    pub addresses: Vec<AddressSnapshot>,
    /// Every contact, in ascending id order.
    pub contacts: Vec<ContactSnapshot>,
    /// Every cut mark, ascending by key and then address.
    pub cuts: Vec<CutMark>,
    /// Whether a rotation journal was ever begun.
    pub rotations_expected: bool,
    /// Whether a started address asks the home router to open a port.
    pub router_mapping: bool,
    /// The language the user chose, if any.
    pub language: Option<Language>,
    /// Every request row, ascending by address and then key.
    pub requests: Vec<RequestRow>,
}
