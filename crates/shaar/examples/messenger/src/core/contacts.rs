//! Contacts of one local address: stable ids, display names, public-key sets, trust and
//! rotation phase.
//!
//! Two contacts are never linked, even when the same person appears under two addresses:
//! each address owns its own contact records. A contact holds public keys only. The
//! contact-facing model operations, the invariant check and the snapshot conversion also
//! live here.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use shaar::{Contact as SdkContact, ContactState, PeerKey};

use super::DisplayName;
use super::state::{
    AddressId, AddressSnapshot, Command, MAX_ADDRESSES, MAX_CUT_MARKS, Model, ModelError,
    SNAPSHOT_VERSION, Snapshot, ensure,
};

pub use super::state::{ContactKeys, ContactKeysError, MAX_REQUESTS_PER_ADDRESS, Offered};

/// Keys one contact may hold unless the model's key limit is set otherwise.
pub const DEFAULT_KEY_LIMIT: usize = 8;
/// Hard maximum of the model's key limit.
pub const MAX_KEYS_PER_CONTACT: usize = 16;
/// Most contacts one address may hold.
pub const MAX_CONTACTS_PER_ADDRESS: usize = 256;
/// Longest allowed key-store label, in characters.
pub const KEY_LABEL_MAX: usize = 64;

/// A key-store label naming where one address's secret key is kept; never a secret.
///
/// A label holds 1 to [`KEY_LABEL_MAX`] ASCII letters, digits, `.`, `-` or `_`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyLabel(String);

/// Why a key-store label was rejected; the rejected text is never stored or echoed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyLabelError {
    /// The label is empty.
    Empty,
    /// The label is longer than [`KEY_LABEL_MAX`] characters.
    TooLong,
    /// The label holds a character outside ASCII letters, digits, `.`, `-` and `_`.
    InvalidChar,
}

impl KeyLabel {
    /// Validates a key-store label.
    pub fn new(candidate: &str) -> Result<Self, KeyLabelError> {
        if candidate.is_empty() {
            return Err(KeyLabelError::Empty);
        }
        if candidate.chars().count() > KEY_LABEL_MAX {
            return Err(KeyLabelError::TooLong);
        }
        if !candidate.chars().all(is_label_char) {
            return Err(KeyLabelError::InvalidChar);
        }
        Ok(Self(candidate.to_owned()))
    }

    /// The label text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_label_char(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
}

impl fmt::Display for KeyLabelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "key-store label is empty",
            Self::TooLong => "key-store label exceeds the 64-character limit",
            Self::InvalidChar => "key-store label holds a disallowed character",
        })
    }
}

impl std::error::Error for KeyLabelError {}

/// Stable identifier of one contact, chosen by the caller; the model never generates one.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub struct ContactId(u64);

impl ContactId {
    /// Wraps a raw identifier value.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// The raw identifier value.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Stable identifier of the conversation kept with one contact; it survives renames and a
/// confirmed rotation to another address.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub struct ConversationId(u64);

impl ConversationId {
    /// Wraps a raw identifier value.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// The raw identifier value.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// The trust state of one contact.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum TrustState {
    /// Added but neither accepted nor blocked yet.
    Pending,
    /// Trusted: the contact may be chosen for a rotation.
    Accepted,
    /// Refused: the contact takes part in no rotation.
    Blocked,
}

impl fmt::Display for TrustState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Pending => "pending",
            Self::Accepted => "accepted",
            Self::Blocked => "blocked",
        })
    }
}

/// The rotation phase of one contact on its address.
///
/// A confirmed rotation moves the contact to the target address, where it is `Active`
/// again, so the model has no moved or retired phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ContactPhase {
    /// Normal: the contact may be chosen for a rotation.
    Active,
    /// Chosen in a running rotation; the planner refuses it as busy.
    Redirecting,
}

impl ContactPhase {
    fn sdk_state(self) -> ContactState {
        match self {
            Self::Active => ContactState::Active,
            Self::Redirecting => ContactState::Redirecting,
        }
    }
}

/// One contact of one address.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Contact {
    id: ContactId,
    conversation: ConversationId,
    address: AddressId,
    name: DisplayName,
    keys: ContactKeys,
    trust: TrustState,
    phase: ContactPhase,
    offered: Option<Offered>,
}

impl Contact {
    /// A new pending contact with one current key, active on its address.
    pub(crate) fn new(
        id: ContactId,
        conversation: ConversationId,
        address: AddressId,
        name: DisplayName,
        key: PeerKey,
    ) -> Self {
        Self {
            id,
            conversation,
            address,
            name,
            keys: ContactKeys::single(key),
            trust: TrustState::Pending,
            phase: ContactPhase::Active,
            offered: None,
        }
    }

    /// The stable contact id.
    pub fn id(&self) -> ContactId {
        self.id
    }

    /// The stable conversation id.
    pub fn conversation(&self) -> ConversationId {
        self.conversation
    }

    /// The address the contact belongs to.
    pub fn address(&self) -> AddressId {
        self.address
    }

    /// The display name; names need not be unique.
    pub fn name(&self) -> &DisplayName {
        &self.name
    }

    /// The contact's public keys.
    pub fn keys(&self) -> &ContactKeys {
        &self.keys
    }

    /// The trust state.
    pub fn trust(&self) -> TrustState {
        self.trust
    }

    /// The rotation phase.
    pub fn phase(&self) -> ContactPhase {
        self.phase
    }

    /// The key the contact offers to move to and that is not accepted yet, if any.
    pub fn offered(&self) -> Option<Offered> {
        self.offered
    }

    /// The planner's view of this contact: its current key and its phase as [`ContactState`].
    pub fn sdk_contact(&self) -> SdkContact {
        SdkContact {
            key: self.keys.current(),
            state: self.phase.sdk_state(),
        }
    }

    /// The plain snapshot of this contact, for a later store; public keys only.
    pub(crate) fn snapshot(&self) -> ContactSnapshot {
        ContactSnapshot {
            id: self.id,
            conversation: self.conversation,
            address: self.address,
            name: self.name.clone(),
            keys: self.keys.keys().to_vec(),
            current: self.keys.current(),
            trust: self.trust,
            phase: self.phase,
            spent: self.keys.spent().to_vec(),
            offered: self.offered,
        }
    }

    /// Replaces the offered key.
    pub(crate) fn set_offered(&mut self, offered: Option<Offered>) {
        self.offered = offered;
    }

    /// Renames the contact.
    pub(crate) fn rename(&mut self, name: DisplayName) {
        self.name = name;
    }

    /// Replaces the trust state.
    pub(crate) fn set_trust(&mut self, trust: TrustState) {
        self.trust = trust;
    }

    /// Replaces the rotation phase.
    pub(crate) fn set_phase(&mut self, phase: ContactPhase) {
        self.phase = phase;
    }

    /// Mutable access to the key set for validated key changes.
    pub(crate) fn keys_mut(&mut self) -> &mut ContactKeys {
        &mut self.keys
    }

    /// Moves the contact to another address, where it is active again.
    pub(crate) fn move_to(&mut self, address: AddressId) {
        self.address = address;
        self.phase = ContactPhase::Active;
    }
}

/// One contact in a `Snapshot`, as a plain value that carries public keys only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContactSnapshot {
    /// The stable contact id.
    pub id: ContactId,
    /// The stable conversation id.
    pub conversation: ConversationId,
    /// The address the contact belongs to.
    pub address: AddressId,
    /// The display name.
    pub name: DisplayName,
    /// Every key of the contact, oldest first.
    pub keys: Vec<PeerKey>,
    /// The current key; one of `keys`.
    pub current: PeerKey,
    /// The trust state.
    pub trust: TrustState,
    /// The rotation phase.
    pub phase: ContactPhase,
    /// The keys of `keys` that are neither admitted nor dialed.
    pub spent: Vec<PeerKey>,
    /// The offered key that is not accepted yet.
    pub offered: Option<Offered>,
}

/// The SDK planner input of one address: its accepted contacts and the chosen keys.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RotationInput {
    contacts: Vec<SdkContact>,
    chosen: Vec<PeerKey>,
}

impl RotationInput {
    /// The address's accepted contacts in [`ContactId`] order, in the planner's form.
    pub fn contacts(&self) -> &[SdkContact] {
        &self.contacts
    }

    /// The current keys of the chosen contacts, in the caller's order.
    pub fn chosen(&self) -> &[PeerKey] {
        &self.chosen
    }
}

impl Model {
    /// The contact with `id`, if any.
    pub fn contact(&self, id: ContactId) -> Option<&Contact> {
        self.raw_contact(id)
    }

    /// The contacts of `address`, in ascending [`ContactId`] order.
    pub fn contacts_of(&self, address: AddressId) -> impl Iterator<Item = &Contact> {
        self.raw_contacts()
            .filter(move |contact| contact.address() == address)
    }

    /// Converts one address's contacts and a selection into the input of `plan_rotation`.
    ///
    /// Only accepted contacts are listed for the planner; a pending or blocked contact is
    /// outside every rotation and choosing one is refused. Each listed contact appears with
    /// its current key and its phase, so the planner refuses a redirecting contact as busy
    /// and a duplicate chosen id as a duplicate contact. The choice bound is the planner's
    /// own `RotationBounds`.
    pub fn rotation_input(
        &self,
        address: AddressId,
        chosen: &[ContactId],
    ) -> Result<RotationInput, ModelError> {
        if self.address(address).is_none() {
            return Err(ModelError::UnknownAddress(address));
        }
        let contacts = self
            .contacts_of(address)
            .filter(|contact| contact.trust() == TrustState::Accepted)
            .map(Contact::sdk_contact)
            .collect();
        let mut keys = Vec::new();
        for id in chosen {
            let Some(contact) = self.contact(*id) else {
                return Err(ModelError::UnknownContact(*id));
            };
            if contact.address() != address {
                return Err(ModelError::ContactNotOnAddress {
                    contact: *id,
                    address,
                });
            }
            if contact.trust() != TrustState::Accepted {
                return Err(ModelError::ContactNotAccepted(*id));
            }
            keys.push(contact.keys().current());
        }
        Ok(RotationInput {
            contacts,
            chosen: keys,
        })
    }

    /// The planner input that begins the offer to a redirecting contact again, for the
    /// current key it has now: it is listed as active, else the planner refuses it as busy.
    pub fn reoffer_input(&self, contact: ContactId) -> Result<RotationInput, ModelError> {
        let Some(found) = self.contact(contact) else {
            return Err(ModelError::UnknownContact(contact));
        };
        ensure(
            found.phase() == ContactPhase::Redirecting,
            ModelError::PhaseConflict(contact),
        )?;
        let mut input = self.rotation_input(found.address(), &[contact])?;
        let key = found.keys().current();
        for listed in &mut input.contacts {
            if listed.key == key {
                listed.state = ContactState::Active;
            }
        }
        Ok(input)
    }

    /// Restores one contact from a snapshot through the same rules as the commands.
    pub(crate) fn restore_contact(&mut self, contact: ContactSnapshot) -> Result<(), ModelError> {
        let Some((first, rest)) = contact.keys.split_first() else {
            return Err(ModelError::NoKeys);
        };
        self.apply(Command::AddContact {
            id: contact.id,
            address: contact.address,
            conversation: contact.conversation,
            name: contact.name,
            key: *first,
        })?;
        for key in rest {
            self.apply(Command::AddKey {
                contact: contact.id,
                key: *key,
            })?;
        }
        self.apply(Command::SetTrust {
            contact: contact.id,
            trust: contact.trust,
        })?;
        self.apply(Command::SetCurrentKey {
            contact: contact.id,
            key: contact.current,
        })?;
        self.restore_spent(contact.id, contact.spent)?;
        self.apply(Command::SetOffered {
            contact: contact.id,
            offered: contact.offered,
        })?;
        match contact.phase {
            ContactPhase::Active => {}
            ContactPhase::Redirecting => {
                self.apply(Command::BeginRedirect {
                    contact: contact.id,
                })?;
            }
        }
        Ok(())
    }

    /// Verifies every invariant of the model.
    ///
    /// A model returned by [`Model::empty`] and changed only through [`Model::apply`] or
    /// [`Model::from_snapshot`] always passes. The first violated invariant is returned with
    /// a static description that echoes no value.
    pub fn check(&self) -> Result<(), ModelError> {
        ensure(
            self.addresses().count() <= MAX_ADDRESSES,
            ModelError::Invariant("address count exceeds the bound"),
        )?;
        ensure(
            (1..=MAX_KEYS_PER_CONTACT).contains(&self.key_limit()),
            ModelError::Invariant("the key limit is out of range"),
        )?;
        let mut own_keys: BTreeSet<PeerKey> = BTreeSet::new();
        let mut labels: BTreeSet<&str> = BTreeSet::new();
        for address in self.addresses() {
            ensure(
                own_keys.insert(address.key()),
                ModelError::Invariant("two addresses share a public key"),
            )?;
            ensure(
                labels.insert(address.key_label().as_str()),
                ModelError::Invariant("two addresses share a key-store label"),
            )?;
        }
        let mut counts: BTreeMap<AddressId, usize> = BTreeMap::new();
        let mut conversations: BTreeSet<ConversationId> = BTreeSet::new();
        let mut contact_keys: BTreeSet<(AddressId, PeerKey)> = BTreeSet::new();
        for contact in self.raw_contacts() {
            let address = contact.address();
            ensure(
                self.address(address).is_some(),
                ModelError::Invariant("a contact belongs to a missing address"),
            )?;
            let count = counts.entry(address).or_insert(0);
            *count += 1;
            ensure(
                *count <= MAX_CONTACTS_PER_ADDRESS,
                ModelError::Invariant("address contact count exceeds the bound"),
            )?;
            ensure(
                contact.keys().is_valid(self.key_limit()),
                ModelError::Invariant("a contact key set is invalid"),
            )?;
            for key in contact.keys().keys() {
                ensure(
                    !own_keys.contains(key),
                    ModelError::Invariant("a contact key is an own address key"),
                )?;
                ensure(
                    contact_keys.insert((address, *key)),
                    ModelError::Invariant("an address repeats a contact key"),
                )?;
            }
            ensure(
                conversations.insert(contact.conversation()),
                ModelError::Invariant("two contacts share a conversation id"),
            )?;
            ensure(
                contact.phase() == ContactPhase::Active || contact.trust() == TrustState::Accepted,
                ModelError::Invariant("a non-active contact must be accepted"),
            )?;
        }
        ensure(
            self.cuts().count() <= MAX_CUT_MARKS,
            ModelError::Invariant("cut mark count exceeds the bound"),
        )?;
        ensure(
            self.cuts().all(|mark| self.address(mark.address).is_some()),
            ModelError::Invariant("a cut mark names a missing address"),
        )?;
        self.check_key_index()?;
        for address in self.addresses() {
            ensure(
                address.requests().len() <= MAX_REQUESTS_PER_ADDRESS,
                ModelError::Invariant("address request count exceeds the bound"),
            )?;
            for (key, _) in address.requests().rows() {
                ensure(
                    !own_keys.contains(&key),
                    ModelError::Invariant("a request row holds an own address key"),
                )?;
                ensure(
                    !self.request_key_taken(address.id(), key),
                    ModelError::Invariant("a request row holds a key known locally"),
                )?;
            }
        }
        Ok(())
    }

    /// Returns a plain, secret-free snapshot of the model: public keys and key-store labels
    /// only, never a seed.
    ///
    /// The observed serving state is not saved; a loaded model observes every address as
    /// stopped.
    pub fn snapshot(&self) -> Snapshot {
        let addresses = self
            .addresses()
            .map(|address| AddressSnapshot {
                id: address.id(),
                label: address.label().clone(),
                key: address.key(),
                key_label: address.key_label().clone(),
                wanted: address.wanted(),
                requests_on: address.requests().is_on(),
            })
            .collect();
        let contacts = self.raw_contacts().map(Contact::snapshot).collect();
        Snapshot {
            version: SNAPSHOT_VERSION,
            key_limit: self.key_limit(),
            addresses,
            contacts,
            cuts: self.cuts().collect(),
            rotations_expected: self.expects_rotations(),
            router_mapping: self.router_mapping(),
            language: self.language(),
            requests: self.all_requests().collect(),
        }
    }

    /// Rebuilds a model from a snapshot.
    ///
    /// The version must be [`SNAPSHOT_VERSION`]; an unknown version and every duplicate,
    /// over-bound or inconsistent value are refused with the typed error of the equivalent
    /// command. A loaded address observes the stopped state.
    pub fn from_snapshot(snapshot: Snapshot) -> Result<Self, ModelError> {
        if snapshot.version != SNAPSHOT_VERSION {
            return Err(ModelError::SnapshotVersion);
        }
        let mut model = Self::empty();
        // The limit first, so every contact is restored under it.
        model.apply(Command::SetKeyLimit {
            limit: snapshot.key_limit,
        })?;
        for address in snapshot.addresses {
            model.apply(Command::AddAddress {
                id: address.id,
                label: address.label,
                key: address.key,
                key_label: address.key_label,
            })?;
            model.apply(Command::SetWanted {
                address: address.id,
                wanted: address.wanted,
            })?;
            // Requests are on by default, also for a snapshot that says nothing.
            if !address.requests_on {
                model.apply(Command::SetRequests {
                    address: address.id,
                    on: false,
                })?;
            }
        }
        // The rows before the contacts: restoring a contact of a key that also asked is
        // the local record winning over the knock.
        for row in snapshot.requests {
            model.restore_request(row)?;
        }
        for contact in snapshot.contacts {
            model.restore_contact(contact)?;
        }
        // After the contacts, so that restoring their keys marks nothing by itself.
        for mark in snapshot.cuts {
            model.restore_cut(mark)?;
        }
        // A snapshot saved by an earlier model may hold a row that a since-applied change
        // has made known locally; the load reconciles instead of refusing it.
        model.reconcile_requests();
        if snapshot.rotations_expected {
            model.apply(Command::ExpectRotations)?;
        }
        model.apply(Command::SetRouterMapping {
            on: snapshot.router_mapping,
        })?;
        if let Some(language) = snapshot.language {
            model.apply(Command::SetLanguage { language })?;
        }
        model.check()?;
        Ok(model)
    }
}
