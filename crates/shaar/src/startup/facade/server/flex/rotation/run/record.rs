//! The record of the rotations and its ktav document, version 1: ids, keys, the
//! window end and the contact states; no seed, proof or signature. Reading
//! validates everything, and no error or `Debug` output prints a key or an id.

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize, Serializer};

use crate::RotationBounds;
use crate::identity::PeerKey;

/// The identifier of one rotation; not all zeros.
pub(crate) type RotationId = [u8; 16];

pub(super) const MAX_ROTATIONS: usize = 64;
/// Contact entries in all rotations together.
pub(super) const MAX_ENTRIES: usize = 2048;
/// Groups of one rotation.
pub(super) const MAX_GROUPS: usize = 32;
/// Contacts of one rotation.
pub(super) const MAX_CONTACTS: usize = 256;
pub(super) const MAX_DOCUMENT_BYTES: usize = 1 << 20;
const VERSION: u32 = 1;

// A plan of the planner always fits one rotation.
const _: () = assert!(
    RotationBounds::HARD.contacts <= MAX_CONTACTS && RotationBounds::HARD.groups <= MAX_GROUPS
);

/// The stored state of one contact in one rotation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum MemberState {
    Planned,
    Offered,
    Moved,
    Cancelled,
    /// Removed from the old key while it was only offered.
    Cut,
    /// Removed from the old key after it had moved: it stays a contact of its target.
    #[serde(rename = "moved-cut")]
    MovedCut,
}

/// Why a record was not read or an event was refused. A `usize` is a position in
/// the input of the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JournalError {
    TooLarge,
    Sealed,
    Malformed,
    Version,
    BadId,
    BadKey,
    ZeroId,
    RepeatedId,
    TooManyRotations,
    TooManyEntries,
    TooManyGroups,
    TooManyContacts,
    EmptyRotation,
    EmptyGroup,
    RepeatedContact,
    ContactTwice,
    ContactIsSource,
    TargetIsSource,
    TargetIsContact,
    RepeatedTarget,
    MissingTarget,
    PlannedAfterCommit,
    IdInUse,
    Window,
    ContactBusy(usize),
    ContactNotActive(usize),
    UnknownRotation,
    UnknownContact(usize),
    WrongSource,
    GroupCount,
    AlreadyOffered,
    NotOffered,
    Cancelled,
    Cut,
    Stale,
    WindowClosed,
    Unfinished,
}

impl fmt::Display for JournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rule = match self {
            Self::TooLarge => "the rotation journal is larger than 1 MiB",
            Self::Sealed => "the rotation journal is not one that this seal opens",
            Self::Malformed => "the rotation journal is not a valid ktav document of its schema",
            Self::Version => "the rotation journal version is not 1",
            Self::BadId => "a rotation id is not 32 lowercase hex digits",
            Self::BadKey => "a key is not a public key in 64 lowercase hex digits",
            Self::ZeroId => "a rotation id is all zeros",
            Self::RepeatedId => "a rotation id appears twice",
            Self::TooManyRotations => "more than 64 rotations",
            Self::TooManyEntries => "more than 2048 contact entries",
            Self::TooManyGroups => "more than 32 groups in one rotation",
            Self::TooManyContacts => "more than 256 contacts in one rotation",
            Self::EmptyRotation => "a rotation has no group",
            Self::EmptyGroup => "a group has no contact",
            Self::RepeatedContact => "a contact appears twice in one rotation",
            Self::ContactTwice => "a contact of one source has two entries that are not cancelled",
            Self::ContactIsSource => "a contact is the source key",
            Self::TargetIsSource => "a target is the source key",
            Self::TargetIsContact => "a target is a contact key of its rotation",
            Self::RepeatedTarget => "two groups of one rotation have the same target",
            Self::MissingTarget => "a group that needs a target has none",
            Self::PlannedAfterCommit => "a contact is planned in a rotation that was offered",
            Self::IdInUse => "the rotation id names another rotation",
            Self::Window => "the window is closed or longer than 30 days",
            Self::ContactBusy(at) => return write!(f, "contact at position {at} is busy"),
            Self::ContactNotActive(at) => {
                return write!(f, "contact at position {at} is moved or cut");
            }
            Self::UnknownRotation => "no such rotation",
            Self::UnknownContact(at) => {
                return write!(f, "contact at position {at} is not in the rotation");
            }
            Self::WrongSource => "the rotation belongs to another source",
            Self::GroupCount => "the target count differs from the group count",
            Self::AlreadyOffered => "the rotation was offered with other targets",
            Self::NotOffered => "the contact was not offered yet",
            Self::Cancelled => "the contact is cancelled",
            Self::Cut => "the contact is cut",
            Self::Stale => "the target is not the current one",
            Self::WindowClosed => "the rotation window is closed",
            Self::Unfinished => "the rotation still has a planned or an open offer",
        };
        f.write_str(rule)
    }
}

impl std::error::Error for JournalError {}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Group {
    /// Absent until the rotation is offered.
    pub(super) target: Option<PeerKey>,
    /// The key the plan named for this group; absent for a fresh one.
    pub(super) expected: Option<PeerKey>,
    pub(super) contacts: BTreeMap<PeerKey, MemberState>,
}

impl Group {
    pub(super) fn is_planned(&self) -> bool {
        self.contacts
            .values()
            .any(|&state| state == MemberState::Planned)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Rotation {
    pub(super) source: PeerKey,
    /// The Unix second at which the window closes.
    pub(super) not_after: u64,
    pub(super) groups: Vec<Group>,
}

impl Rotation {
    pub(super) fn entries(&self) -> usize {
        self.groups.iter().map(|group| group.contacts.len()).sum()
    }

    /// The group and state of `contact`: one lookup per group, at most 32.
    pub(super) fn member(&self, contact: &PeerKey) -> Option<(usize, MemberState)> {
        self.groups
            .iter()
            .enumerate()
            .find_map(|(index, group)| group.contacts.get(contact).map(|&state| (index, state)))
    }

    /// Every entry as group index, contact and state.
    pub(super) fn members(&self) -> impl Iterator<Item = (usize, PeerKey, MemberState)> {
        self.groups.iter().enumerate().flat_map(|(index, group)| {
            group
                .contacts
                .iter()
                .map(move |(&contact, &state)| (index, contact, state))
        })
    }

    /// The rules of one target key that do not concern the other targets.
    pub(super) fn check_target(&self, target: PeerKey) -> Result<(), JournalError> {
        if target == self.source {
            return Err(JournalError::TargetIsSource);
        }
        if self.member(&target).is_some() {
            return Err(JournalError::TargetIsContact);
        }
        Ok(())
    }

    /// The rules between the targets and the states of a rotation that was read.
    fn check(&self) -> Result<(), JournalError> {
        let offered = self.groups.iter().any(|group| group.target.is_some());
        for (index, group) in self.groups.iter().enumerate() {
            if let Some(expected) = group.expected {
                self.check_target(expected)?;
                if self.groups[..index]
                    .iter()
                    .any(|earlier| earlier.expected == Some(expected))
                {
                    return Err(JournalError::RepeatedTarget);
                }
                if group.target.is_some_and(|target| target != expected) {
                    return Err(JournalError::Stale);
                }
            }
            if let Some(target) = group.target {
                self.check_target(target)?;
                if self.groups[..index]
                    .iter()
                    .any(|earlier| earlier.target == Some(target))
                {
                    return Err(JournalError::RepeatedTarget);
                }
            } else if group.contacts.values().any(|&state| {
                matches!(
                    state,
                    MemberState::Offered
                        | MemberState::Moved
                        | MemberState::Cut
                        | MemberState::MovedCut
                )
            }) {
                return Err(JournalError::MissingTarget);
            }
            if offered && group.is_planned() {
                return Err(JournalError::PlannedAfterCommit);
            }
        }
        Ok(())
    }
}

/// The rotations of an application; `Default` is the empty record.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Journal {
    pub(super) rotations: BTreeMap<RotationId, Rotation>,
}

impl fmt::Debug for Journal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Journal")
            .field("rotations", &self.rotations.len())
            .field("entries", &self.entries())
            .finish()
    }
}

/// Lowercase hex, the canonical text of an id and of a key.
pub(super) struct Hex<'a>(pub(super) &'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl Serialize for Hex<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document<T> {
    version: u32,
    rotations: Vec<RotationText<T>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RotationText<T> {
    id: T,
    source: T,
    not_after: u64,
    groups: Vec<GroupText<T>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupText<T> {
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected: Option<T>,
    contacts: Vec<ContactText<T>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContactText<T> {
    key: T,
    state: MemberState,
}

impl Journal {
    /// The contact entries of all rotations.
    pub(super) fn entries(&self) -> usize {
        self.rotations.values().map(Rotation::entries).sum()
    }

    /// The canonical document: rotations by id, contacts by key.
    pub(crate) fn encode(&self) -> Result<String, JournalError> {
        let rotations = self
            .rotations
            .iter()
            .map(|(id, rotation)| RotationText {
                id: Hex(id),
                source: Hex(rotation.source.as_bytes()),
                not_after: rotation.not_after,
                groups: rotation
                    .groups
                    .iter()
                    .map(|group| GroupText {
                        target: group.target.as_ref().map(|key| Hex(key.as_bytes())),
                        expected: group.expected.as_ref().map(|key| Hex(key.as_bytes())),
                        contacts: group
                            .contacts
                            .iter()
                            .map(|(key, &state)| ContactText {
                                key: Hex(key.as_bytes()),
                                state,
                            })
                            .collect(),
                    })
                    .collect(),
            })
            .collect();
        let document = Document {
            version: VERSION,
            rotations,
        };
        let text = ktav::to_string(&document).map_err(|_| JournalError::Malformed)?;
        if text.len() > MAX_DOCUMENT_BYTES {
            return Err(JournalError::TooLarge);
        }
        Ok(text)
    }

    /// Reads and validates a document. The parser's own error is dropped: it may
    /// quote the input.
    pub(crate) fn decode(text: &str) -> Result<Self, JournalError> {
        if text.len() > MAX_DOCUMENT_BYTES {
            return Err(JournalError::TooLarge);
        }
        let document: Document<String> =
            ktav::from_str(text).map_err(|_| JournalError::Malformed)?;
        if document.version != VERSION {
            return Err(JournalError::Version);
        }
        check_sizes(&document.rotations)?;
        let mut journal = Self::default();
        // (source, contact) pairs that hold an entry which is not cancelled.
        let mut held = HashSet::new();
        for text in &document.rotations {
            let id = parse_id(&text.id)?;
            if journal.rotations.contains_key(&id) {
                return Err(JournalError::RepeatedId);
            }
            let rotation = read_rotation(text)?;
            for (_, contact, state) in rotation.members() {
                if state != MemberState::Cancelled && !held.insert((rotation.source, contact)) {
                    return Err(JournalError::ContactTwice);
                }
            }
            journal.rotations.insert(id, rotation);
        }
        Ok(journal)
    }
}

/// The count bounds, before any key is parsed.
fn check_sizes(rotations: &[RotationText<String>]) -> Result<(), JournalError> {
    if rotations.len() > MAX_ROTATIONS {
        return Err(JournalError::TooManyRotations);
    }
    let mut entries = 0;
    for rotation in rotations {
        if rotation.groups.is_empty() {
            return Err(JournalError::EmptyRotation);
        }
        if rotation.groups.len() > MAX_GROUPS {
            return Err(JournalError::TooManyGroups);
        }
        if rotation
            .groups
            .iter()
            .any(|group| group.contacts.is_empty())
        {
            return Err(JournalError::EmptyGroup);
        }
        let contacts: usize = rotation
            .groups
            .iter()
            .map(|group| group.contacts.len())
            .sum();
        if contacts > MAX_CONTACTS {
            return Err(JournalError::TooManyContacts);
        }
        entries += contacts;
    }
    if entries > MAX_ENTRIES {
        return Err(JournalError::TooManyEntries);
    }
    Ok(())
}

fn read_rotation(text: &RotationText<String>) -> Result<Rotation, JournalError> {
    let source = parse_key(&text.source)?;
    let mut groups: Vec<Group> = Vec::with_capacity(text.groups.len());
    for group in &text.groups {
        let target = group.target.as_deref().map(parse_key).transpose()?;
        let expected = group.expected.as_deref().map(parse_key).transpose()?;
        let mut contacts = BTreeMap::new();
        for entry in &group.contacts {
            let key = parse_key(&entry.key)?;
            if key == source {
                return Err(JournalError::ContactIsSource);
            }
            let earlier = groups.iter().any(|held| held.contacts.contains_key(&key));
            if earlier || contacts.insert(key, entry.state).is_some() {
                return Err(JournalError::RepeatedContact);
            }
        }
        groups.push(Group {
            target,
            expected,
            contacts,
        });
    }
    let rotation = Rotation {
        source,
        not_after: text.not_after,
        groups,
    };
    rotation.check()?;
    Ok(rotation)
}

fn canonical_hex(text: &str, digits: usize) -> bool {
    text.len() == digits && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_id(text: &str) -> Result<RotationId, JournalError> {
    if !canonical_hex(text, 32) {
        return Err(JournalError::BadId);
    }
    let id = u128::from_str_radix(text, 16)
        .map_err(|_| JournalError::BadId)?
        .to_be_bytes();
    if id == [0; 16] {
        return Err(JournalError::ZeroId);
    }
    Ok(id)
}

fn parse_key(text: &str) -> Result<PeerKey, JournalError> {
    if !canonical_hex(text, 64) {
        return Err(JournalError::BadKey);
    }
    PeerKey::parse_hex_key(text).ok_or(JournalError::BadKey)
}
