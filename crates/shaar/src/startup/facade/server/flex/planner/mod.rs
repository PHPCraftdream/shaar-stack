//! The pure selective-rotation planner.
//!
//! [`plan_rotation`] decides which chosen contacts of a source address move
//! to which target key. It only plans: it creates no key, contacts nobody,
//! stops nothing, and reads no clock, randomness or secret key. The
//! application keeps the contact list, the choice, the targets, the key store
//! and the journal; the executor drives the plan.
//!
//! Each group becomes one new live address. The planner does not know how many
//! the application can serve: an [`AddressRegistry`](crate::AddressRegistry)
//! holds 8 live addresses by default
//! ([`DEFAULT_LIVE_LIMIT`](crate::DEFAULT_LIVE_LIMIT)) and at most 32
//! ([`HARD_LIVE_LIMIT`](crate::HARD_LIVE_LIMIT)), the source address included.
//! So through a registry one rotation with a key per contact serves at most 7
//! contacts by default and 31 at the highest limit, fewer when other addresses
//! are live, although [`RotationBounds::DEFAULT`] allows 32 groups.
//!
//! Validation runs in a fixed order and the first failure wins: the bounds
//! range, the contact-list contract (`contacts` repeats no key and never
//! contains the source), a non-empty choice, the contact bound, the choice
//! shape (known and distinct contacts), the contact states (`Active` only),
//! the group bound, the partition shape, the target count and the target
//! rules. Errors carry positions, never key material.
//!
//! Complexity: `C = contacts.len()` is not bounded by the planner and
//! `n = chosen.len() <= 256`; one pass over `contacts` builds a hash map of
//! its keys and states in O(C) expected time (it also enforces the contract),
//! membership, state and target-in-use checks are O(1) expected, the
//! earlier-choice scan and the partition position lookup are O(n^2), the
//! target checks are O(g^2) and the output is O(n + g). A plan owns one
//! `Vec<RotationGroup>` plus one `Vec<PeerKey>` per group instead of one flat
//! list: at most 33 small allocations once per user action buy the direct
//! `group.contacts()` loop of the executor.

use std::collections::HashMap;
use std::fmt;

use crate::identity::PeerKey;

/// One lifecycle state of a contact on the source address.
///
/// More variants may be added in later versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContactState {
    /// The contact is active and may be chosen for rotation.
    Active,
    /// Another running rotation already moves this contact.
    Redirecting,
    /// The contact was moved to a new key.
    Moved,
    /// The contact was retired.
    Retired,
}

/// One contact of the source address: its key and its lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Contact {
    /// The contact's public key.
    pub key: PeerKey,
    /// The contact's state on the source address.
    pub state: ContactState,
}

/// The target key of one group.
///
/// More variants may be added in later versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RotationTarget {
    /// An existing key the executor must serve for this group.
    Key(PeerKey),
    /// A key the executor generates for this group.
    Fresh,
}

/// How the chosen contacts are split into groups.
///
/// More variants may be added in later versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Grouping {
    /// All chosen contacts move to one new key.
    OneNewKey,
    /// Every chosen contact gets its own group, in choice order.
    PerContact,
    /// Explicit disjoint groups covering the choice exactly; each group's
    /// contacts are normalised to the order of `chosen`.
    Partition(Vec<Vec<PeerKey>>),
}

/// The contact and group bounds of one rotation request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotationBounds {
    /// The maximum number of chosen contacts.
    pub contacts: usize,
    /// The maximum number of groups.
    pub groups: usize,
}

impl RotationBounds {
    /// Default bounds: 64 contacts and 32 groups. Each group becomes one new
    /// live address; an [`AddressRegistry`](crate::AddressRegistry) holds 8 by
    /// default and at most 32, the source address included, so serving the
    /// groups may be bounded well below this (see the module documentation).
    pub const DEFAULT: Self = Self {
        contacts: 64,
        groups: 32,
    };

    /// Hard ceiling: 256 contacts and 32 groups.
    pub const HARD: Self = Self {
        contacts: 256,
        groups: 32,
    };
}

/// One request to plan a selective rotation.
///
/// `contacts` must repeat no key and must not contain `source`; `chosen`
/// names the contacts to move, in the caller's order; `targets[i]` is the
/// target of group `i`.
#[non_exhaustive]
#[derive(Debug)]
pub struct RotationRequest<'a> {
    /// The source address key.
    pub source: PeerKey,
    /// All contacts of the source address.
    pub contacts: &'a [Contact],
    /// The contacts to move to a new key; must be non-empty.
    pub chosen: &'a [PeerKey],
    /// How the chosen contacts are grouped.
    pub grouping: Grouping,
    /// One target per group, in group order.
    pub targets: &'a [RotationTarget],
    /// The bounds enforced by the planner.
    pub bounds: RotationBounds,
}

impl<'a> RotationRequest<'a> {
    /// Creates a planner request from its inputs.
    pub fn new(
        source: PeerKey,
        contacts: &'a [Contact],
        chosen: &'a [PeerKey],
        grouping: Grouping,
        targets: &'a [RotationTarget],
        bounds: RotationBounds,
    ) -> Self {
        Self {
            source,
            contacts,
            chosen,
            grouping,
            targets,
            bounds,
        }
    }
}

/// The planned groups of one selective rotation, in group order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationPlan {
    source: PeerKey,
    groups: Vec<RotationGroup>,
}

/// One group of a plan: its target and the contacts it moves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationGroup {
    target: RotationTarget,
    contacts: Vec<PeerKey>,
}

impl RotationPlan {
    /// The source address key.
    pub fn source(&self) -> PeerKey {
        self.source
    }

    /// The groups of the plan, in group order.
    pub fn groups(&self) -> &[RotationGroup] {
        &self.groups
    }

    /// The target of `contact`, or `None` when the plan does not move it.
    pub fn target_of(&self, contact: &PeerKey) -> Option<RotationTarget> {
        self.groups
            .iter()
            .find(|group| group.contacts.contains(contact))
            .map(|group| group.target.clone())
    }
}

impl RotationGroup {
    /// The target key of the group.
    pub fn target(&self) -> RotationTarget {
        self.target.clone()
    }

    /// The contacts of the group, in the order of `chosen`.
    pub fn contacts(&self) -> &[PeerKey] {
        &self.contacts
    }
}

/// Why a rotation request could not be planned; every payload is a position
/// or a count, never key material.
///
/// More variants may be added in later versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// `bounds.contacts` is zero or above the hard ceiling.
    ContactsBoundRange,
    /// `bounds.groups` is zero or above the hard ceiling.
    GroupsBoundRange,
    /// `contacts[i]` is the source key.
    ContactIsSource(usize),
    /// `contacts[i]` repeats an earlier contact key.
    RepeatedContact(usize),
    /// `chosen` is empty.
    EmptyChoice,
    /// `chosen.len()` exceeds `bounds.contacts`.
    TooManyContacts {
        /// The number of chosen contacts.
        chosen: usize,
        /// The allowed maximum.
        bound: usize,
    },
    /// `chosen[i]` is not a contact of the source.
    UnknownContact(usize),
    /// `chosen[i]` repeats an earlier chosen contact.
    DuplicateContact(usize),
    /// `chosen[i]` is already redirecting in another rotation.
    ContactBusy(usize),
    /// `chosen[i]` is moved or retired.
    ContactNotActive(usize),
    /// The group count exceeds `bounds.groups`.
    TooManyGroups {
        /// The number of groups the grouping implies.
        groups: usize,
        /// The allowed maximum.
        bound: usize,
    },
    /// Partition group `g` is empty.
    EmptyGroup(usize),
    /// Partition group `g` names a key outside `chosen`.
    UnknownGroupContact(usize),
    /// Partition group `g` repeats a contact placed earlier.
    GroupsOverlap(usize),
    /// `chosen[i]` is in no partition group.
    ChoiceNotCovered(usize),
    /// The target count differs from the group count.
    TargetCount {
        /// The number of groups.
        groups: usize,
        /// The number of supplied targets.
        targets: usize,
    },
    /// Group `g` targets the source key.
    TargetIsSource(usize),
    /// Group `g` repeats an earlier group's target key.
    DuplicateTarget(usize),
    /// Group `g` targets a key of `contacts`.
    TargetInUse(usize),
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ContactsBoundRange => f.write_str("contacts bound is outside the allowed range"),
            Self::GroupsBoundRange => f.write_str("groups bound is outside the allowed range"),
            Self::ContactIsSource(index) => {
                write!(f, "contact at position {index} is the source key")
            }
            Self::RepeatedContact(index) => {
                write!(f, "contact at position {index} repeats an earlier contact")
            }
            Self::EmptyChoice => f.write_str("no contacts were chosen"),
            Self::TooManyContacts { chosen, bound } => {
                write!(
                    f,
                    "too many chosen contacts: {chosen} exceeds the bound of {bound}"
                )
            }
            Self::UnknownContact(index) => {
                write!(
                    f,
                    "contact at position {index} is not a contact of the source"
                )
            }
            Self::DuplicateContact(index) => {
                write!(
                    f,
                    "contact at position {index} repeats an earlier chosen contact"
                )
            }
            Self::ContactBusy(index) => {
                write!(f, "contact at position {index} is already redirecting")
            }
            Self::ContactNotActive(index) => {
                write!(f, "contact at position {index} is not active")
            }
            Self::TooManyGroups { groups, bound } => {
                write!(f, "too many groups: {groups} exceeds the bound of {bound}")
            }
            Self::EmptyGroup(group) => write!(f, "group at position {group} is empty"),
            Self::UnknownGroupContact(group) => {
                write!(
                    f,
                    "group at position {group} names a contact outside the chosen set"
                )
            }
            Self::GroupsOverlap(group) => {
                write!(f, "group at position {group} repeats a contact")
            }
            Self::ChoiceNotCovered(index) => {
                write!(f, "chosen contact at position {index} is in no group")
            }
            Self::TargetCount { groups, targets } => {
                write!(
                    f,
                    "target count {targets} does not match the group count {groups}"
                )
            }
            Self::TargetIsSource(group) => {
                write!(f, "group at position {group} targets the source key")
            }
            Self::DuplicateTarget(group) => {
                write!(f, "group at position {group} repeats an earlier target key")
            }
            Self::TargetInUse(group) => {
                write!(f, "group at position {group} targets a contact key")
            }
        }
    }
}

impl std::error::Error for PlanError {}

const UNPLACED: u8 = 0xFF;
const MARKER_SLOTS: usize = 256;
const _: () = assert!(RotationBounds::HARD.contacts <= MARKER_SLOTS);

/// Plans a selective rotation from `request`.
///
/// Pure: the same request always yields the same plan, and the planner
/// performs no I/O and reads no clock, randomness or secret key. Group order
/// is the caller's (`Partition` order, choice order for `PerContact`, one
/// group for `OneNewKey`); contacts inside every group follow the order of
/// `chosen`. The first failing rule of the documented order wins.
pub fn plan_rotation(request: &RotationRequest<'_>) -> Result<RotationPlan, PlanError> {
    let bounds = request.bounds;
    if !(1..=RotationBounds::HARD.contacts).contains(&bounds.contacts) {
        return Err(PlanError::ContactsBoundRange);
    }
    if !(1..=RotationBounds::HARD.groups).contains(&bounds.groups) {
        return Err(PlanError::GroupsBoundRange);
    }

    let mut states: HashMap<PeerKey, ContactState> = HashMap::with_capacity(request.contacts.len());
    for (index, contact) in request.contacts.iter().enumerate() {
        if contact.key == request.source {
            return Err(PlanError::ContactIsSource(index));
        }
        if states.insert(contact.key, contact.state).is_some() {
            return Err(PlanError::RepeatedContact(index));
        }
    }

    let chosen = request.chosen;
    if chosen.is_empty() {
        return Err(PlanError::EmptyChoice);
    }
    if chosen.len() > bounds.contacts {
        return Err(PlanError::TooManyContacts {
            chosen: chosen.len(),
            bound: bounds.contacts,
        });
    }

    for (index, key) in chosen.iter().enumerate() {
        if !states.contains_key(key) {
            return Err(PlanError::UnknownContact(index));
        }
        if chosen[..index].contains(key) {
            return Err(PlanError::DuplicateContact(index));
        }
    }
    for (index, key) in chosen.iter().enumerate() {
        let Some(state) = states.get(key) else {
            return Err(PlanError::UnknownContact(index));
        };
        match state {
            ContactState::Active => {}
            ContactState::Redirecting => return Err(PlanError::ContactBusy(index)),
            ContactState::Moved | ContactState::Retired => {
                return Err(PlanError::ContactNotActive(index));
            }
        }
    }

    let group_count = match &request.grouping {
        Grouping::OneNewKey => 1,
        Grouping::PerContact => chosen.len(),
        Grouping::Partition(partition) => partition.len(),
    };
    if group_count > bounds.groups {
        return Err(PlanError::TooManyGroups {
            groups: group_count,
            bound: bounds.groups,
        });
    }

    let mut placed = [UNPLACED; MARKER_SLOTS];
    if let Grouping::Partition(partition) = &request.grouping {
        for (group_index, members) in partition.iter().enumerate() {
            if members.is_empty() {
                return Err(PlanError::EmptyGroup(group_index));
            }
            let marker = group_marker(group_index);
            for member in members {
                let Some(position) = chosen.iter().position(|key| key == member) else {
                    return Err(PlanError::UnknownGroupContact(group_index));
                };
                if placed[position] != UNPLACED {
                    return Err(PlanError::GroupsOverlap(group_index));
                }
                placed[position] = marker;
            }
        }
        for (position, marker) in placed[..chosen.len()].iter().enumerate() {
            if *marker == UNPLACED {
                return Err(PlanError::ChoiceNotCovered(position));
            }
        }
    }

    if request.targets.len() != group_count {
        return Err(PlanError::TargetCount {
            groups: group_count,
            targets: request.targets.len(),
        });
    }
    for (group_index, target) in request.targets.iter().enumerate() {
        let RotationTarget::Key(key) = target else {
            continue;
        };
        if *key == request.source {
            return Err(PlanError::TargetIsSource(group_index));
        }
        let repeated = request.targets[..group_index].iter().any(
            |earlier| matches!(earlier, RotationTarget::Key(earlier_key) if earlier_key == key),
        );
        if repeated {
            return Err(PlanError::DuplicateTarget(group_index));
        }
        if states.contains_key(key) {
            return Err(PlanError::TargetInUse(group_index));
        }
    }

    let groups = match &request.grouping {
        Grouping::OneNewKey => vec![RotationGroup {
            target: request.targets[0].clone(),
            contacts: chosen.to_vec(),
        }],
        Grouping::PerContact => chosen
            .iter()
            .zip(request.targets)
            .map(|(key, target)| RotationGroup {
                target: target.clone(),
                contacts: vec![*key],
            })
            .collect(),
        Grouping::Partition(partition) => partition
            .iter()
            .enumerate()
            .map(|(group_index, _)| {
                let marker = group_marker(group_index);
                RotationGroup {
                    target: request.targets[group_index].clone(),
                    contacts: chosen
                        .iter()
                        .enumerate()
                        .filter(|(position, _)| placed[*position] == marker)
                        .map(|(_, key)| *key)
                        .collect(),
                }
            })
            .collect(),
    };
    Ok(RotationPlan {
        source: request.source,
        groups,
    })
}

fn group_marker(group_index: usize) -> u8 {
    u8::try_from(group_index).expect("a validated group index fits in one byte")
}

#[cfg(test)]
mod tests;
