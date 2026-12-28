//! The closed command and change sets of the model.

use shaar::{PeerKey, ServingState};

use super::{AddressId, Offered, RunState};
use crate::core::contacts::{ContactId, ContactPhase, ConversationId, KeyLabel, TrustState};
use crate::core::{DisplayName, Language};

/// One intent applied to the model by [`Model::apply`](super::Model::apply).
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
    /// Adds a non-current public key to a contact, also while it is redirected: it may
    /// change its own key then. The cut marks of the contact's keys follow to the new key,
    /// and the command is refused when they do not fit.
    AddKey { contact: ContactId, key: PeerKey },
    /// Makes one of a contact's keys the current one, in any phase.
    SetCurrentKey { contact: ContactId, key: PeerKey },
    /// Removes a non-current public key from a contact, in any phase: a full key set
    /// must make room for a new key.
    RemoveKey { contact: ContactId, key: PeerKey },
    /// The current key of a contact has proven itself: its other keys are spent, neither
    /// admitted nor dialed until one is current again. No cut mark changes.
    SpendKeys { contact: ContactId },
    /// Saves, or drops, the key a contact offers and that is not accepted yet. No host
    /// admits it and it is no key of the contact, so no rule of keys or cut marks applies
    /// to it but that it is no own address key.
    SetOffered {
        contact: ContactId,
        offered: Option<Offered>,
    },
    /// Cuts `key`, and every key of the records holding it, from an address. Made durable
    /// before the `Rotator` is asked to cut. A contact need not be on the address.
    CutKey { address: AddressId, key: PeerKey },
    /// Lets a cut contact back on an address, also against a cut that the rotation journal
    /// still records.
    LetBack { address: AddressId, key: PeerKey },
    /// Records that a rotation journal exists from now on. Made durable before the first
    /// rotation is begun.
    ExpectRotations,
    /// Sets whether addresses started from now on ask the home router to open a port.
    SetRouterMapping { on: bool },
    /// Saves the language the user chose for the page.
    SetLanguage { language: Language },
    /// Sets how many keys one contact may hold: 1 to
    /// [`MAX_KEYS_PER_CONTACT`](crate::core::contacts::MAX_KEYS_PER_CONTACT), never below
    /// the keys a contact already holds.
    SetKeyLimit { limit: usize },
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
    /// Sets whether knocks on an address become request rows; off keeps the rows.
    SetRequests { address: AddressId, on: bool },
    /// Records a knock of an unknown data peer key with its first local time in
    /// milliseconds. The gate rules of [`Model::request_gate`](super::Model::request_gate)
    /// hold, the bound is 32 rows and a duplicate changes nothing.
    ObserveRequest {
        address: AddressId,
        key: PeerKey,
        first: u64,
    },
    /// Removes one retained row even while requests are off. Later knocks remain eligible.
    RefuseRequest { address: AddressId, key: PeerKey },
    /// Accepts a request: adds the pending contact with the requested key and takes the row
    /// away in one step. Any refusal leaves the request.
    AcceptRequest {
        contact: ContactId,
        conversation: ConversationId,
        address: AddressId,
        name: DisplayName,
        key: PeerKey,
    },
}

/// One fact that changed in the model, returned by [`Model::apply`](super::Model::apply) in a
/// fixed order.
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
    /// A non-current key was removed from a contact.
    ContactKeyRemoved { contact: ContactId, key: PeerKey },
    /// The keys a contact had before its current one are spent.
    ContactKeysSpent { contact: ContactId },
    /// The offered key of a contact was saved or dropped.
    ContactOffered { contact: ContactId },
    /// Keys were cut from an address.
    CutMarked { address: AddressId },
    /// Cut keys were let back on an address.
    CutLifted { address: AddressId },
    /// A rotation journal is expected from now on.
    RotationsExpected,
    /// The router mapping setting changed.
    RouterMapping { on: bool },
    /// The saved language changed.
    Language { language: Language },
    /// The key limit of the model changed.
    KeyLimit { limit: usize },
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
    /// The request switch of an address changed.
    RequestsSwitch { address: AddressId, on: bool },
    /// A knock became a request row.
    RequestLogged { address: AddressId, key: PeerKey },
    /// A request row was accepted or refused.
    RequestRemoved { address: AddressId, key: PeerKey },
}
