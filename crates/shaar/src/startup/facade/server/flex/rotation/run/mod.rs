//! The journal of the selective rotations of an application: the pure state
//! machine over it (FLEX-L8a), its file and its single owner task (FLEX-L8b).
//! The record and the state machine use no file, clock, randomness or secret.
//!
//! A contact goes `planned -> offered | cancelled`, `offered -> moved |
//! cancelled | cut`, `cut -> cancelled` when the cut is lifted and `moved ->
//! moved-cut`; `cancelled` and `moved-cut` are final. A cut concerns the old key
//! only, so a cut contact that had moved stays a contact of its target.
//!
//! Every event reads one record and gives the next one or a refusal, and the
//! given record never changes, so the executor can write the next one before any
//! effect. An event clones the record (at most 2048 entries), once per action.
//!
//! The window is open while `now < not_after`. A planned contact stays busy at
//! any time. Choosing a contact again after its window closed cancels the old
//! entry in the same step, so one source never holds two entries of a contact
//! that are not cancelled.

mod file;
mod owner;
mod record;
mod seal;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fmt;

use record::{Group, Hex, MAX_ENTRIES, MAX_ROTATIONS, MemberState, Rotation};

pub(super) use file::{FileError, JournalAt, SystemDisk};
pub(super) use owner::{EffectError, Effects, JournalHandle, QUEUE, RunError};
pub(super) use record::{Journal, JournalError, RotationId};
pub use seal::JournalSeal;
#[cfg(test)]
pub(super) use seal::ToySeal;

use crate::identity::PeerKey;
use crate::network::{RotationOffer, RotationPhase};
use crate::{RotationPlan, RotationTarget};

/// The longest window a Server takes.
const MAX_WINDOW_SECONDS: u64 = 30 * 24 * 60 * 60;

/// Where a contact stands now: the stored state, and the closed window of an
/// offer, which is derived and never stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Planned,
    Offered,
    WindowClosed,
    Moved,
    Cancelled,
    Cut,
    MovedCut,
}

impl Status {
    fn of(state: MemberState, closed: bool) -> Self {
        match state {
            MemberState::Planned => Self::Planned,
            MemberState::Offered if closed => Self::WindowClosed,
            MemberState::Offered => Self::Offered,
            MemberState::Moved => Self::Moved,
            MemberState::Cancelled => Self::Cancelled,
            MemberState::Cut => Self::Cut,
            MemberState::MovedCut => Self::MovedCut,
        }
    }
}

/// One target key that must be served. `Debug` prints no key and no id.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Served {
    pub(crate) rotation_id: RotationId,
    pub(crate) group: usize,
    pub(crate) target: PeerKey,
}

impl fmt::Debug for Served {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Served")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

/// One rotation as the driver reads it.
pub(crate) struct Outline {
    pub(crate) source: PeerKey,
    pub(crate) not_after: u64,
    pub(crate) groups: Vec<OutlineGroup>,
}

/// The keys of one group: the one the rotation was offered with, and the one its
/// plan named.
#[derive(Clone, Copy)]
pub(crate) struct OutlineGroup {
    pub(crate) target: Option<PeerKey>,
    pub(crate) expected: Option<PeerKey>,
}

/// The key a plan names for `group`; none for a fresh one.
fn named(group: &crate::RotationGroup) -> Option<PeerKey> {
    match group.target() {
        RotationTarget::Key(key) => Some(key),
        RotationTarget::Fresh => None,
    }
}

/// The key-store label of the target of one group; derived, not stored.
pub(crate) fn target_label(id: &RotationId, group: usize) -> String {
    format!("r{}-{group}", Hex(id))
}

/// The entry of a contact that is not cancelled.
struct Held {
    rotation_id: RotationId,
    group: usize,
    state: MemberState,
    not_after: u64,
}

impl Rotation {
    /// Nothing is planned and no offer is open.
    fn finished(&self, now: u64) -> bool {
        self.members().all(|(_, _, state)| match state {
            MemberState::Planned => false,
            MemberState::Offered => now >= self.not_after,
            MemberState::Moved
            | MemberState::Cancelled
            | MemberState::Cut
            | MemberState::MovedCut => true,
        })
    }

    fn offer(&self, rotation_id: RotationId, group: usize) -> Option<RotationOffer> {
        Some(RotationOffer {
            rotation_id,
            target: self.groups.get(group)?.target?,
            window_end: self.not_after,
        })
    }

    /// Whether this rotation is what `begin` would make of `plan`.
    fn is_request(&self, plan: &RotationPlan, not_after: u64) -> bool {
        let same = |(held, planned): (&Group, &crate::RotationGroup)| {
            held.expected == named(planned)
                && held.contacts.len() == planned.contacts().len()
                && planned
                    .contacts()
                    .iter()
                    .all(|key| held.contacts.contains_key(key))
        };
        self.source == plan.source()
            && self.not_after == not_after
            && self.groups.len() == plan.groups().len()
            && self.groups.iter().zip(plan.groups()).all(same)
    }
}

impl Journal {
    /// Records `plan` as the rotation `id`, every contact planned. The same
    /// source, window end and groups under the same id change nothing.
    /// `ContactBusy` and `ContactNotActive` count the contacts in plan order.
    pub(crate) fn begin(
        &self,
        plan: &RotationPlan,
        id: RotationId,
        not_after: u64,
        now: u64,
    ) -> Result<Self, JournalError> {
        if id == [0; 16] {
            return Err(JournalError::ZeroId);
        }
        if let Some(held) = self.rotations.get(&id) {
            return if held.is_request(plan, not_after) {
                Ok(self.clone())
            } else {
                Err(JournalError::IdInUse)
            };
        }
        if not_after <= now || not_after - now > MAX_WINDOW_SECONDS {
            return Err(JournalError::Window);
        }
        if self.rotations.len() >= MAX_ROTATIONS {
            return Err(JournalError::TooManyRotations);
        }
        let chosen: usize = plan
            .groups()
            .iter()
            .map(|group| group.contacts().len())
            .sum();
        if self.entries() + chosen > MAX_ENTRIES {
            return Err(JournalError::TooManyEntries);
        }
        let held = self.held(plan.source());
        let mut lapsed = Vec::new();
        let contacts = plan.groups().iter().flat_map(|group| group.contacts());
        for (position, contact) in contacts.enumerate() {
            let Some(entry) = held.get(contact) else {
                continue;
            };
            match entry.state {
                MemberState::Planned => return Err(JournalError::ContactBusy(position)),
                MemberState::Offered if now < entry.not_after => {
                    return Err(JournalError::ContactBusy(position));
                }
                MemberState::Offered => {
                    lapsed.push((entry.rotation_id, entry.group, *contact));
                }
                MemberState::Moved | MemberState::Cut | MemberState::MovedCut => {
                    return Err(JournalError::ContactNotActive(position));
                }
                MemberState::Cancelled => {}
            }
        }
        let mut next = self.clone();
        for (rotation_id, group, contact) in lapsed {
            next.set(rotation_id, group, contact, MemberState::Cancelled);
        }
        let groups = plan
            .groups()
            .iter()
            .map(|group| Group {
                target: None,
                expected: named(group),
                contacts: group
                    .contacts()
                    .iter()
                    .map(|&contact| (contact, MemberState::Planned))
                    .collect(),
            })
            .collect();
        let rotation = Rotation {
            source: plan.source(),
            not_after,
            groups,
        };
        next.rotations.insert(id, rotation);
        Ok(next)
    }

    /// The one commit point: `targets[i]` is the key of group `i` and every
    /// planned contact becomes offered. A group whose contacts are all cancelled
    /// needs none, and a key given for it is not recorded. A repeat with the
    /// recorded targets changes nothing. A planned contact is offered only before
    /// the window closes at `now`.
    pub(crate) fn offer_all(
        &self,
        id: RotationId,
        targets: &[Option<PeerKey>],
        now: u64,
    ) -> Result<Self, JournalError> {
        let rotation = self.rotation(&id)?;
        if targets.len() != rotation.groups.len() {
            return Err(JournalError::GroupCount);
        }
        if !rotation.groups.iter().any(Group::is_planned) {
            let repeated = rotation.groups.iter().zip(targets).all(|(group, given)| {
                match (group.target, given) {
                    (None, _) => true,
                    (Some(held), Some(given)) => held == *given,
                    (Some(_), None) => group
                        .contacts
                        .values()
                        .all(|&state| state == MemberState::Cancelled),
                }
            });
            return if repeated {
                Ok(self.clone())
            } else {
                Err(JournalError::AlreadyOffered)
            };
        }
        // The targets may have taken long: a closed window offers nothing.
        if now >= rotation.not_after {
            return Err(JournalError::Window);
        }
        let mut next = self.clone();
        let groups = &mut next
            .rotations
            .get_mut(&id)
            .ok_or(JournalError::UnknownRotation)?
            .groups;
        for (index, (group, &given)) in rotation.groups.iter().zip(targets).enumerate() {
            if !group.is_planned() {
                continue;
            }
            let target = given.ok_or(JournalError::MissingTarget)?;
            rotation.check_target(target)?;
            if group.expected.is_some_and(|expected| expected != target) {
                return Err(JournalError::Stale);
            }
            if groups[..index]
                .iter()
                .any(|earlier| earlier.target == Some(target))
            {
                return Err(JournalError::RepeatedTarget);
            }
            groups[index].target = Some(target);
            for state in groups[index].contacts.values_mut() {
                if *state == MemberState::Planned {
                    *state = MemberState::Offered;
                }
            }
        }
        Ok(next)
    }

    /// The verified acceptance of `target` by `contact` at `now`. An offer moves
    /// only inside its window; a moved contact is confirmed again at any time.
    pub(crate) fn accept(
        &self,
        source: PeerKey,
        contact: PeerKey,
        id: RotationId,
        target: PeerKey,
        now: u64,
    ) -> Result<Self, JournalError> {
        let rotation = self.rotation(&id)?;
        if rotation.source != source {
            return Err(JournalError::WrongSource);
        }
        let (group, state) = rotation
            .member(&contact)
            .ok_or(JournalError::UnknownContact(0))?;
        match state {
            MemberState::Planned => return Err(JournalError::NotOffered),
            MemberState::Cancelled => return Err(JournalError::Cancelled),
            MemberState::Cut | MemberState::MovedCut => return Err(JournalError::Cut),
            MemberState::Offered | MemberState::Moved => {}
        }
        if rotation.groups[group].target != Some(target) {
            return Err(JournalError::Stale);
        }
        if state == MemberState::Offered && now >= rotation.not_after {
            return Err(JournalError::WindowClosed);
        }
        Ok(self.with(id, group, contact, MemberState::Moved))
    }

    /// Cancels the planned and offered ones of `contacts`. The second value holds
    /// the positions of the moved and cut ones, which cannot be cancelled and
    /// stay as they are. One unknown contact refuses the whole call.
    pub(crate) fn cancel(
        &self,
        id: RotationId,
        contacts: &[PeerKey],
    ) -> Result<(Self, Vec<usize>), JournalError> {
        let rotation = self.rotation(&id)?;
        let mut next = self.clone();
        let mut kept = Vec::new();
        for (position, contact) in contacts.iter().enumerate() {
            let (group, state) = rotation
                .member(contact)
                .ok_or(JournalError::UnknownContact(position))?;
            match state {
                MemberState::Planned | MemberState::Offered => {
                    next.set(id, group, *contact, MemberState::Cancelled);
                }
                MemberState::Moved | MemberState::Cut | MemberState::MovedCut => {
                    kept.push(position);
                }
                MemberState::Cancelled => {}
            }
        }
        Ok((next, kept))
    }

    /// Records the hard cut of an offered or moved contact from the old key; a
    /// repeat changes nothing.
    pub(crate) fn cut(&self, id: RotationId, contact: PeerKey) -> Result<Self, JournalError> {
        let (group, state) = self
            .rotation(&id)?
            .member(&contact)
            .ok_or(JournalError::UnknownContact(0))?;
        let cut = match state {
            MemberState::Offered | MemberState::Cut => MemberState::Cut,
            MemberState::Moved | MemberState::MovedCut => MemberState::MovedCut,
            MemberState::Planned => return Err(JournalError::NotOffered),
            MemberState::Cancelled => return Err(JournalError::Cancelled),
        };
        Ok(self.with(id, group, contact, cut))
    }

    /// Lifts the hard cut of a contact that was only offered: its entry becomes
    /// cancelled, so the contact is kept out no more and may be chosen again. Every
    /// other state stays, and the cut of a moved contact is final.
    pub(crate) fn lift_cut(&self, id: RotationId, contact: PeerKey) -> Result<Self, JournalError> {
        let (group, state) = self
            .rotation(&id)?
            .member(&contact)
            .ok_or(JournalError::UnknownContact(0))?;
        match state {
            MemberState::Cut => Ok(self.with(id, group, contact, MemberState::Cancelled)),
            MemberState::MovedCut => Err(JournalError::ContactNotActive(0)),
            MemberState::Planned
            | MemberState::Offered
            | MemberState::Moved
            | MemberState::Cancelled => Ok(self.clone()),
        }
    }

    /// Drops a finished rotation with its moved and cut entries, so the journal
    /// no longer restores or refuses them. An unknown id changes nothing, so a
    /// repeat is harmless. A cut key leaves `cuts` here: the application must
    /// drop it from its own contact list first.
    pub(crate) fn forget(&self, id: RotationId, now: u64) -> Result<Self, JournalError> {
        if self.is_finished(id, now) == Some(false) {
            return Err(JournalError::Unfinished);
        }
        let mut next = self.clone();
        next.rotations.remove(&id);
        Ok(next)
    }

    /// Whether no contact is planned or has an open offer; `None` for an unknown id.
    pub(crate) fn is_finished(&self, id: RotationId, now: u64) -> Option<bool> {
        self.rotations
            .get(&id)
            .map(|rotation| rotation.finished(now))
    }

    /// The hard-cut contacts of `source`, moved or not, each once: a contact has
    /// one entry that is not cancelled. `restore` omits them, so before the source
    /// starts these keys leave its allowed keys.
    pub(crate) fn cuts(&self, source: PeerKey) -> Vec<PeerKey> {
        self.rotations
            .values()
            .filter(|rotation| rotation.source == source)
            .flat_map(Rotation::members)
            .filter(|&(_, _, state)| matches!(state, MemberState::Cut | MemberState::MovedCut))
            .map(|(_, contact, _)| contact)
            .collect()
    }

    /// The offered and moved contacts of `source`, each once, as the Server
    /// restores them; offers with a closed window are included.
    pub(crate) fn restore(&self, source: PeerKey) -> Vec<(PeerKey, RotationOffer, RotationPhase)> {
        self.recorded(source)
            .filter_map(|(contact, offer, state)| {
                let phase = match state {
                    MemberState::Offered => RotationPhase::Offered,
                    MemberState::Moved => RotationPhase::Moved,
                    _ => return None,
                };
                Some((contact, offer, phase))
            })
            .collect()
    }

    /// The offered, moved and moved-cut contacts of `source`, each once, with their
    /// offers.
    fn recorded(
        &self,
        source: PeerKey,
    ) -> impl Iterator<Item = (PeerKey, RotationOffer, MemberState)> {
        self.rotations
            .iter()
            .filter(move |(_, rotation)| rotation.source == source)
            .flat_map(|(&id, rotation)| {
                rotation
                    .members()
                    .filter_map(move |(group, contact, state)| {
                        let held = matches!(
                            state,
                            MemberState::Offered | MemberState::Moved | MemberState::MovedCut
                        );
                        let offer = rotation.offer(id, group).filter(|_| held)?;
                        Some((contact, offer, state))
                    })
            })
    }

    /// What to offer on the Server of `source`: the open offers at `now`. A window
    /// that ends further ahead than a Server takes (a clock set back) is shortened.
    pub(crate) fn offers(&self, source: PeerKey, now: u64) -> Vec<(PeerKey, RotationOffer)> {
        let latest = now.saturating_add(MAX_WINDOW_SECONDS);
        self.restore(source)
            .into_iter()
            .filter(|(_, offer, phase)| *phase == RotationPhase::Offered && now < offer.window_end)
            .map(|(contact, mut offer, _)| {
                offer.window_end = offer.window_end.min(latest);
                (contact, offer)
            })
            .collect()
    }

    /// The targets with a moved or openly offered contact. A contact cut after it
    /// moved counts as moved; one cut while only offered needs no target.
    pub(crate) fn served(&self, now: u64) -> Vec<Served> {
        let mut served = Vec::new();
        for (&rotation_id, rotation) in &self.rotations {
            for (group, held) in rotation.groups.iter().enumerate() {
                let needed = held.contacts.values().any(|&state| match state {
                    MemberState::Moved | MemberState::MovedCut => true,
                    MemberState::Offered => now < rotation.not_after,
                    MemberState::Planned | MemberState::Cancelled | MemberState::Cut => false,
                });
                if let Some(target) = held.target.filter(|_| needed) {
                    served.push(Served {
                        rotation_id,
                        group,
                        target,
                    });
                }
            }
        }
        served
    }

    /// Whether `id` names a rotation of the record.
    pub(crate) fn holds(&self, id: RotationId) -> bool {
        self.rotations.contains_key(&id)
    }

    /// The ids of the rotations, in order.
    pub(crate) fn ids(&self) -> impl Iterator<Item = RotationId> {
        self.rotations.keys().copied()
    }

    /// The source, window end and group keys of `id`.
    pub(crate) fn outline(&self, id: RotationId) -> Option<Outline> {
        let rotation = self.rotations.get(&id)?;
        let groups = rotation
            .groups
            .iter()
            .map(|group| OutlineGroup {
                target: group.target,
                expected: group.expected,
            })
            .collect();
        Some(Outline {
            source: rotation.source,
            not_after: rotation.not_after,
            groups,
        })
    }

    /// Group index, contact and status of every entry of `id`; empty when unknown.
    pub(crate) fn statuses(
        &self,
        id: RotationId,
        now: u64,
    ) -> impl Iterator<Item = (usize, PeerKey, Status)> {
        self.rotations
            .get(&id)
            .into_iter()
            .flat_map(move |rotation| {
                let closed = now >= rotation.not_after;
                rotation
                    .members()
                    .map(move |(group, contact, state)| (group, contact, Status::of(state, closed)))
            })
    }

    fn rotation(&self, id: &RotationId) -> Result<&Rotation, JournalError> {
        self.rotations.get(id).ok_or(JournalError::UnknownRotation)
    }

    /// One pass over the record, so that `begin` is not quadratic.
    fn held(&self, source: PeerKey) -> HashMap<PeerKey, Held> {
        let mut held = HashMap::new();
        for (&rotation_id, rotation) in &self.rotations {
            if rotation.source != source {
                continue;
            }
            for (group, contact, state) in rotation.members() {
                if state != MemberState::Cancelled {
                    let entry = Held {
                        rotation_id,
                        group,
                        state,
                        not_after: rotation.not_after,
                    };
                    held.insert(contact, entry);
                }
            }
        }
        held
    }

    fn set(&mut self, id: RotationId, group: usize, contact: PeerKey, state: MemberState) {
        let entry = self
            .rotations
            .get_mut(&id)
            .and_then(|rotation| rotation.groups.get_mut(group))
            .and_then(|group| group.contacts.get_mut(&contact));
        if let Some(entry) = entry {
            *entry = state;
        }
    }

    /// A copy of the record with one entry changed.
    fn with(&self, id: RotationId, group: usize, contact: PeerKey, state: MemberState) -> Self {
        let mut next = self.clone();
        next.set(id, group, contact, state);
        next
    }
}
