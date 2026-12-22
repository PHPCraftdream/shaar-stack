//! The in-memory application model: local addresses, their contacts and pure transitions.
//!
//! The model is a plain value: it reads no clock and no randomness and performs no I/O.
//! Every change goes through [`Model::apply`], which validates a command completely before
//! mutating anything, so a refused command leaves the model unchanged. The invariant check
//! and the snapshot conversion live in the contact module. A snapshot carries public keys
//! and key-store labels only, never a seed.

use std::collections::BTreeMap;
use std::fmt;

use shaar::{PeerKey, ServingState};

use super::DisplayName;
use super::contacts::{
    Contact, ContactId, ContactKeysError, ContactPhase, ContactSnapshot, ConversationId, KeyLabel,
    MAX_CONTACTS_PER_ADDRESS, TrustState,
};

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
}

/// The whole in-memory model: every local address and every contact.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Model {
    addresses: BTreeMap<AddressId, Address>,
    contacts: BTreeMap<ContactId, Contact>,
}

impl Model {
    /// An empty model with no addresses and no contacts.
    pub fn empty() -> Self {
        Self {
            addresses: BTreeMap::new(),
            contacts: BTreeMap::new(),
        }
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

    /// Applies one command to the model.
    ///
    /// Pure: the same command on the same model always yields the same changes, and a
    /// refused command leaves the model unchanged. A command that changes nothing yields no
    /// changes. [`Command::RemoveAddress`] emits one [`Change::ContactRemoved`] per removed
    /// contact in ascending [`ContactId`] order and then [`Change::AddressRemoved`]; every
    /// other command emits at most one change. Each command checks its rules in a fixed order
    /// and returns the first failure.
    pub fn apply(&mut self, command: Command) -> Result<Vec<Change>, ModelError> {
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
                let mut changes = Vec::with_capacity(removed.len() + 1);
                for contact in removed {
                    self.contacts.remove(&contact);
                    changes.push(Change::ContactRemoved { contact });
                }
                self.addresses.remove(&address);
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
            Command::RemoveContact { contact } => {
                ensure(
                    self.contact_ref(contact)?.phase() == ContactPhase::Active,
                    ModelError::PhaseConflict(contact),
                )?;
                self.contacts.remove(&contact);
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
                ensure(
                    found.phase() == ContactPhase::Active,
                    ModelError::PhaseConflict(contact),
                )?;
                ensure(!self.is_own_key(key), ModelError::OwnKey)?;
                let address = found.address();
                let repeated = self.contacts.values().any(|other| {
                    other.id() != contact
                        && other.address() == address
                        && other.keys().contains(key)
                });
                ensure(!repeated, ModelError::DuplicateKey)?;
                self.contact_mut(contact)?.keys_mut().add(key)?;
                Ok(vec![Change::ContactKeyAdded { contact, key }])
            }
            Command::SetCurrentKey { contact, key } => {
                let found = self.contact_ref(contact)?;
                ensure(
                    found.phase() == ContactPhase::Active,
                    ModelError::PhaseConflict(contact),
                )?;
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

/// One intent applied to the model by [`Model::apply`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Command {
    /// Adds an address in the stopped state with no contacts.
    AddAddress {
        id: AddressId,
        label: DisplayName,
        key: PeerKey,
        key_label: KeyLabel,
    },
    /// Changes the display label of an address.
    RenameAddress {
        address: AddressId,
        label: DisplayName,
    },
    /// Sets the run state the user wants for an address.
    SetWanted {
        address: AddressId,
        wanted: RunState,
    },
    /// Records the serving state observed from an address's Server.
    ObserveServing {
        address: AddressId,
        serving: ServingState,
    },
    /// Removes a stopped address and every contact of it.
    RemoveAddress { address: AddressId },
    /// Adds a pending contact with one current key to an address.
    AddContact {
        id: ContactId,
        address: AddressId,
        conversation: ConversationId,
        name: DisplayName,
        key: PeerKey,
    },
    /// Changes the display name of a contact.
    RenameContact {
        contact: ContactId,
        name: DisplayName,
    },
    /// Removes one contact that is not being redirected; its ids and keys become free and
    /// every other contact stays. The model holds no messages: the caller drops the
    /// contact's conversation, so its unsent texts are discarded on purpose and never sent.
    RemoveContact { contact: ContactId },
    /// Changes the trust state of an active contact; the state cannot move back to pending.
    SetTrust {
        contact: ContactId,
        trust: TrustState,
    },
    /// Adds a non-current public key to an active contact.
    AddKey { contact: ContactId, key: PeerKey },
    /// Makes one of an active contact's keys the current one.
    SetCurrentKey { contact: ContactId, key: PeerKey },
    /// Starts redirecting an accepted active contact.
    BeginRedirect { contact: ContactId },
    /// Abandons a redirect and returns the contact to the active phase.
    CancelRedirect { contact: ContactId },
    /// Confirms a rotation: moves a redirecting contact to the target address, where it is
    /// active again and keeps its conversation id.
    ConfirmRotation {
        contact: ContactId,
        target: AddressId,
    },
}

/// One fact that changed in the model, returned by [`Model::apply`] in a fixed order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Change {
    /// An address was added.
    AddressAdded { address: AddressId },
    /// An address label changed.
    AddressRenamed { address: AddressId },
    /// The wanted run state of an address changed.
    AddressWanted {
        address: AddressId,
        wanted: RunState,
    },
    /// The observed serving state of an address changed.
    AddressServing {
        address: AddressId,
        serving: ServingState,
    },
    /// A stopped address and its contacts were removed.
    AddressRemoved { address: AddressId },
    /// A contact was added.
    ContactAdded { contact: ContactId },
    /// A contact name changed.
    ContactRenamed { contact: ContactId },
    /// A contact trust state changed.
    ContactTrust {
        contact: ContactId,
        trust: TrustState,
    },
    /// A non-current key was added to a contact.
    ContactKeyAdded { contact: ContactId, key: PeerKey },
    /// The current key of a contact changed.
    ContactCurrentKey { contact: ContactId, key: PeerKey },
    /// A contact entered another rotation phase on its address.
    ContactPhase {
        contact: ContactId,
        phase: ContactPhase,
    },
    /// A confirmed rotation moved a contact to another address, where it is active again.
    ContactMoved {
        contact: ContactId,
        from: AddressId,
        to: AddressId,
    },
    /// A contact was removed, alone or with its address.
    ContactRemoved { contact: ContactId },
}

/// Why a command, a snapshot or a model invariant was refused; a payload is an id or a state
/// value, never key material or echoed input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModelError {
    /// The model already holds [`MAX_ADDRESSES`] addresses.
    TooManyAddresses,
    /// The address already holds 256 contacts.
    TooManyContacts,
    /// No address has this id.
    UnknownAddress(AddressId),
    /// An address with this id already exists.
    DuplicateAddressId(AddressId),
    /// Another address already uses this public key.
    DuplicateAddressKey,
    /// Another address already uses this key-store label.
    DuplicateKeyLabel,
    /// The address is not stopped and cannot be removed.
    AddressLive,
    /// No contact has this id.
    UnknownContact(ContactId),
    /// A contact with this id already exists.
    DuplicateContactId(ContactId),
    /// Another contact already uses this conversation id.
    DuplicateConversation(ConversationId),
    /// The key is an own address key or a contact key where the other is required.
    OwnKey,
    /// The key is repeated in the contact or in another contact of the same address.
    DuplicateKey,
    /// A contact must hold at least one public key.
    NoKeys,
    /// A contact holds at most 8 public keys.
    TooManyKeys,
    /// The key is not one of the contact's keys.
    UnknownKey,
    /// The contact does not belong to the given address.
    ContactNotOnAddress {
        contact: ContactId,
        address: AddressId,
    },
    /// The contact is not accepted.
    ContactNotAccepted(ContactId),
    /// The contact's trust state cannot move to the requested one.
    InvalidTrust { from: TrustState, to: TrustState },
    /// The contact's rotation phase does not allow this command.
    PhaseConflict(ContactId),
    /// The target address is the contact's current address.
    SameAddress,
    /// The snapshot version is not the supported one.
    SnapshotVersion,
    /// A model invariant does not hold; the static text names it.
    Invariant(&'static str),
}

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyAddresses => f.write_str("the model holds the maximum of 32 addresses"),
            Self::TooManyContacts => f.write_str("the address holds the maximum of 256 contacts"),
            Self::UnknownAddress(id) => write!(f, "no address has id {}", id.get()),
            Self::DuplicateAddressId(id) => {
                write!(f, "an address with id {} already exists", id.get())
            }
            Self::DuplicateAddressKey => {
                f.write_str("another address already uses this public key")
            }
            Self::DuplicateKeyLabel => {
                f.write_str("another address already uses this key-store label")
            }
            Self::AddressLive => f.write_str("the address is not stopped and cannot be removed"),
            Self::UnknownContact(id) => write!(f, "no contact has id {}", id.get()),
            Self::DuplicateContactId(id) => {
                write!(f, "a contact with id {} already exists", id.get())
            }
            Self::DuplicateConversation(id) => {
                write!(
                    f,
                    "another contact already uses conversation id {}",
                    id.get()
                )
            }
            Self::OwnKey => f.write_str("a key is an own address key or a contact key"),
            Self::DuplicateKey => {
                f.write_str("the key is repeated in the contact or in its address")
            }
            Self::NoKeys => f.write_str("a contact must hold at least one public key"),
            Self::TooManyKeys => f.write_str("a contact holds at most 8 public keys"),
            Self::UnknownKey => f.write_str("the key is not one of the contact's keys"),
            Self::ContactNotOnAddress { contact, address } => write!(
                f,
                "contact {} does not belong to address {}",
                contact.get(),
                address.get()
            ),
            Self::ContactNotAccepted(id) => write!(f, "contact {} is not accepted", id.get()),
            Self::InvalidTrust { from, to } => {
                write!(f, "a contact cannot move from {from} trust to {to} trust")
            }
            Self::PhaseConflict(id) => write!(
                f,
                "the rotation phase of contact {} does not allow this command",
                id.get()
            ),
            Self::SameAddress => f.write_str("the target address is the contact's current address"),
            Self::SnapshotVersion => {
                f.write_str("the snapshot version is not the supported version")
            }
            Self::Invariant(reason) => write!(f, "model invariant violated: {reason}"),
        }
    }
}

impl std::error::Error for ModelError {}

impl From<ContactKeysError> for ModelError {
    fn from(error: ContactKeysError) -> Self {
        match error {
            ContactKeysError::TooManyKeys => Self::TooManyKeys,
            ContactKeysError::DuplicateKey => Self::DuplicateKey,
            ContactKeysError::UnknownKey => Self::UnknownKey,
        }
    }
}

/// Returns `Ok(())` when `condition` holds and `Err(error)` otherwise.
pub(crate) fn ensure(condition: bool, error: ModelError) -> Result<(), ModelError> {
    if condition { Ok(()) } else { Err(error) }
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
}

/// A plain, secret-free snapshot of the model: public keys and key-store labels only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    /// The layout version; must equal [`SNAPSHOT_VERSION`].
    pub version: u16,
    /// Every address, in ascending id order.
    pub addresses: Vec<AddressSnapshot>,
    /// Every contact, in ascending id order.
    pub contacts: Vec<ContactSnapshot>,
}
