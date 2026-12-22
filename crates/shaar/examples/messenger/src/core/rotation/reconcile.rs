//! Bringing the model and the rotations in line. The result depends only on the arguments,
//! and once it is applied the next one is empty, so it may run at load and on every change.

use std::collections::{BTreeMap, BTreeSet};

use shaar::PeerKey;

use super::{Progress, Records, RotationFacts, RotationId, own_addresses};
use crate::core::contacts::{ContactId, ContactPhase, MAX_CONTACTS_PER_ADDRESS, TrustState};
use crate::core::state::{AddressId, Command, Model};

/// One call the `Rotator` still needs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Call {
    /// Cancel these planned or offered contacts.
    Cancel {
        rotation: RotationId,
        contacts: Vec<PeerKey>,
    },
    /// The contact changed its own key: begin a rotation of its current key to `target`
    /// (see [`Model::reoffer_input`]), then cancel `replaces`.
    Reoffer {
        contact: ContactId,
        target: PeerKey,
        replaces: Vec<(RotationId, PeerKey)>,
    },
    /// Drop the rotation from the SDK's journal: nothing of it is worth remembering.
    Forget { rotation: RotationId },
}

/// What is left to do. The model accepts `commands` in their order; `calls` are in the order
/// to make them, every cancel before every forget.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Steps {
    pub commands: Vec<Command>,
    pub calls: Vec<Call>,
}

impl Steps {
    /// Whether the model and the rotations agree.
    pub fn is_empty(&self) -> bool {
        self.commands.is_empty() && self.calls.is_empty()
    }
}

/// What all rotations together say of one contact record.
#[derive(Default)]
struct Seen {
    /// A rotation that is being started names it: nothing is done yet.
    leave: bool,
    /// It accepted a move to this address.
    to: Option<AddressId>,
    /// Its planned and offered entries, each with the target.
    open: Vec<(RotationId, PeerKey, PeerKey)>,
    /// Its current key has moved or was cut, so it cannot be offered again.
    settled: bool,
}

/// The model commands and `Rotator` calls that `rotations` ask for. `starting` holds the
/// target keys of a start whose addresses are not in the model yet: a rotation that names
/// one is left alone, else it would be taken for an orphan and cancelled.
///
/// A move that the model would refuse (the target holds one of the keys, or is full) is not
/// emitted, and the contact stays as it is. Call it only with a view that was read: an empty
/// one ends every redirect.
pub fn reconcile(model: &Model, rotations: &[RotationFacts], starting: &[PeerKey]) -> Steps {
    let own = own_addresses(model);
    let records = Records::of(model);
    let mut seen: BTreeMap<ContactId, Seen> = BTreeMap::new();
    let mut cancels: BTreeMap<RotationId, BTreeSet<PeerKey>> = BTreeMap::new();
    let mut forgets = Vec::new();
    for rotation in rotations {
        let source = own.get(&rotation.source).copied();
        let record = |key: PeerKey| source.and_then(|address| records.get(address, key));
        let started = rotation
            .groups
            .iter()
            .any(|group| group.target.is_some_and(|key| starting.contains(&key)));
        if started {
            for &(key, _) in rotation.groups.iter().flat_map(|group| &group.contacts) {
                if let Some(record) = record(key) {
                    seen.entry(record.id()).or_default().leave = true;
                }
            }
            continue;
        }
        let mut targets_gone = true;
        let mut nothing_offered_stays = true;
        for group in &rotation.groups {
            let target = group
                .target
                .and_then(|key| own.get(&key).map(|&address| (key, address)));
            targets_gone &= target.is_none();
            for &(key, progress) in &group.contacts {
                nothing_offered_stays &= progress.is_pending() || progress == Progress::Cancelled;
                let Some(record) = record(key) else {
                    // Removed, or its source is gone.
                    if progress.is_pending() {
                        cancels.entry(rotation.id).or_default().insert(key);
                    }
                    continue;
                };
                let current = key == record.keys().current();
                let seen = seen.entry(record.id()).or_default();
                match progress {
                    Progress::Planned | Progress::Offered => match target {
                        Some((target, _)) if record.trust() == TrustState::Accepted => {
                            seen.open.push((rotation.id, key, target));
                        }
                        _ => {
                            cancels.entry(rotation.id).or_default().insert(key);
                        }
                    },
                    Progress::Moved | Progress::MovedCut => {
                        seen.settled |= current;
                        if let Some((_, to)) = target
                            && (current || seen.to.is_none())
                        {
                            seen.to = Some(to);
                        }
                    }
                    Progress::Cut => seen.settled |= current,
                    Progress::WindowClosed | Progress::Cancelled => {}
                }
            }
        }
        // A removed source, or a rotation that offered nothing and lost its targets.
        if source.is_none() || (targets_gone && nothing_offered_stays) {
            forgets.push(Call::Forget {
                rotation: rotation.id,
            });
        }
    }
    let mut steps = Steps::default();
    let mut reoffers = Vec::new();
    let mut held: BTreeMap<AddressId, usize> = BTreeMap::new();
    for record in model.raw_contacts() {
        *held.entry(record.address()).or_default() += 1;
    }
    let mut arriving: BTreeSet<(AddressId, PeerKey)> = BTreeSet::new();
    for record in model.raw_contacts() {
        let contact = record.id();
        let seen = seen.remove(&contact).unwrap_or_default();
        if seen.leave {
            continue;
        }
        let redirecting = record.phase() == ContactPhase::Redirecting;
        if let Some(to) = seen.to {
            let keys = record.keys().keys();
            let count = held.entry(to).or_default();
            let fits = record.trust() == TrustState::Accepted
                && *count < MAX_CONTACTS_PER_ADDRESS
                && keys
                    .iter()
                    .all(|&key| records.get(to, key).is_none() && !arriving.contains(&(to, key)));
            if fits {
                *count += 1;
                arriving.extend(keys.iter().map(|&key| (to, key)));
                if !redirecting {
                    steps.commands.push(Command::BeginRedirect { contact });
                }
                steps.commands.push(Command::ConfirmRotation {
                    contact,
                    target: to,
                });
                for (rotation, key, _) in seen.open {
                    cancels.entry(rotation).or_default().insert(key);
                }
            }
            continue;
        }
        let current = record.keys().current();
        let fresh = seen.open.iter().any(|&(_, key, _)| key == current);
        let stale: Vec<_> = seen
            .open
            .iter()
            .filter(|&&(_, key, _)| key != current)
            .collect();
        let reoffer = !fresh && !seen.settled && !stale.is_empty();
        match (fresh || reoffer, redirecting) {
            (true, false) => steps.commands.push(Command::BeginRedirect { contact }),
            (false, true) => steps.commands.push(Command::CancelRedirect { contact }),
            _ => {}
        }
        if let Some(&&(_, _, target)) = stale.first()
            && reoffer
        {
            reoffers.push(Call::Reoffer {
                contact,
                target,
                replaces: stale
                    .iter()
                    .map(|&&(rotation, key, _)| (rotation, key))
                    .collect(),
            });
        } else {
            for &(rotation, key, _) in stale {
                cancels.entry(rotation).or_default().insert(key);
            }
        }
    }
    steps.calls = cancels
        .into_iter()
        .map(|(rotation, contacts)| Call::Cancel {
            rotation,
            contacts: contacts.into_iter().collect(),
        })
        .chain(reoffers)
        .chain(forgets)
        .collect();
    steps
}
