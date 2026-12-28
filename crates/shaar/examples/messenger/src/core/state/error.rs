//! Typed refusals of the model: no variant carries key material or echoed input.

use std::fmt;

use super::AddressId;
use crate::core::contacts::{ContactId, ContactKeysError, ConversationId, TrustState};

/// Why a command, a snapshot or a model invariant was refused; a payload is an id or a state
/// value, never key material or echoed input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModelError {
    /// The model already holds [`MAX_ADDRESSES`](super::MAX_ADDRESSES) addresses.
    TooManyAddresses,
    /// The address already holds 256 contacts.
    TooManyContacts,
    /// The model holds [`MAX_CUT_MARKS`](super::MAX_CUT_MARKS) cut marks.
    TooManyCutMarks,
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
    /// The contact would hold more keys than the key limit of the model.
    TooManyKeys,
    /// The key is not one of the contact's keys.
    UnknownKey,
    /// The current key of a contact cannot be removed.
    CurrentKey,
    /// The key limit is zero or above the hard maximum.
    InvalidKeyLimit,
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
    /// The address keeps 32 request rows already; the knock is reported locally.
    TooManyRequests,
    /// No request row of the address holds this key.
    RequestUnknown,
    /// The key is an own key, a contact key, a spent key, an offered key or a cut key here.
    RequestKnown,
    /// The key is a contact key of another address that is known to be on the move.
    RequestAmbiguous,
    /// Requests are off for the address; the rows are kept.
    RequestsOff,
    /// A model invariant does not hold; the static text names it.
    Invariant(&'static str),
}

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyAddresses => f.write_str("the model holds the maximum of 32 addresses"),
            Self::TooManyContacts => f.write_str("the address holds the maximum of 256 contacts"),
            Self::TooManyCutMarks => f.write_str("the model holds the maximum of 4096 cut marks"),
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
            Self::TooManyKeys => f.write_str("a contact would hold more keys than the key limit"),
            Self::UnknownKey => f.write_str("the key is not one of the contact's keys"),
            Self::CurrentKey => f.write_str("the current key of a contact cannot be removed"),
            Self::InvalidKeyLimit => f.write_str("the key limit must be between 1 and 16"),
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
            Self::TooManyRequests => f.write_str("the address holds the maximum of 32 requests"),
            Self::RequestUnknown => f.write_str("no request of the address holds this key"),
            Self::RequestKnown => {
                f.write_str("the key is an own, contact, spent, offered or cut key here")
            }
            Self::RequestAmbiguous => {
                f.write_str("the key belongs to a redirecting contact at another address")
            }
            Self::RequestsOff => f.write_str("requests are off for the address"),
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
            ContactKeysError::CurrentKey => Self::CurrentKey,
        }
    }
}

/// Returns `Ok(())` when `condition` holds and `Err(error)` otherwise.
pub(crate) fn ensure(condition: bool, error: ModelError) -> Result<(), ModelError> {
    if condition { Ok(()) } else { Err(error) }
}
