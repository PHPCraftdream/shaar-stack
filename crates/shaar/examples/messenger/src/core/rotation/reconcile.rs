//! Bringing the model and the rotations in line. The result depends only on the arguments,
//! so it may run at load and on every change. Once applied, the next one is empty, but for
//! the forget of a rotation whose last open entry a new offer replaced.

use std::collections::{BTreeMap, BTreeSet};

use shaar::PeerKey;

use super::{Admission, Progress, Records, RotationFacts, RotationId, own_addresses};
use crate::core::contacts::{ContactId, ContactPhase, MAX_CONTACTS_PER_ADDRESS, TrustState};
use crate::core::state::{AddressId, Command, CutState, Model};

/// One call the `Rotator` still needs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Call {
    /// Cancel these planned or offered contacts.
    Cancel {
        rotation: RotationId,
        contacts: Vec<PeerKey>,
    },
    /// Cut this contact: the model has a mark that the journal does not.
    Cut {
        rotation: RotationId,
        contact: PeerKey,
    },
    /// Lift the cut of this contact: the user let it back.
    Lift {
        rotation: RotationId,
        contact: PeerKey,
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

/// Why an accepted move cannot be made in the model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MoveRefusal {
    /// The target address already has a record with one of the contact's keys.
    KeyTaken,
    /// The target address holds the most contacts it may.
    TargetFull,
}

/// A contact that accepted a move and stays where it is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Refused {
    pub contact: ContactId,
    pub target: AddressId,
    pub reason: MoveRefusal,
}

/// What is left to do, in `commands` and `calls`, and what to show, in the rest. The model
/// accepts `commands` in their order; `calls` are in the order to make them: the cancels,
/// the cuts, the lifts, the forgets, which free journal places, then the new offers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Steps {
    pub commands: Vec<Command>,
    pub calls: Vec<Call>,
    /// Said again at every run for as long as it holds; nothing is to be done about it.
    pub refused: Vec<Refused>,
    /// Cuts of the journal that the model has no room to mark, to show like `refused`.
    pub unmarked: Vec<(AddressId, PeerKey)>,
}

impl Steps {
    /// Whether nothing is left to do; `refused` and `unmarked` do not count.
    pub fn is_empty(&self) -> bool {
        self.commands.is_empty() && self.calls.is_empty()
    }

    /// Whether a call that takes a contact out of `rotation` is still to be made: an advance
    /// started before it would admit that contact on its new address.
    pub fn keeps_out(&self, rotation: RotationId) -> bool {
        self.calls.iter().any(|call| match call {
            Call::Cancel { rotation: of, .. } | Call::Cut { rotation: of, .. } => *of == rotation,
            _ => false,
        })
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
/// A move that the model would refuse is listed in [`Steps::refused`] instead, and the
/// contact stays as it is. Call it only with a view that was read: an empty
/// one ends every redirect.
///
/// Cut marks and the journal agree in both directions: a cut that the view records is marked,
/// and a marked contact that the view does not record as cut is cut again. A record with a
/// cut key on its address is offered nothing there. A cut that the user let back is lifted
/// in the journal, unless its rotation is dropped.
pub fn reconcile(model: &Model, rotations: &[RotationFacts], starting: &[PeerKey]) -> Steps {
    let own = own_addresses(model);
    let records = Records::of(model);
    let admission = Admission::new(model, rotations);
    let mut seen: BTreeMap<ContactId, Seen> = BTreeMap::new();
    let mut cancels: BTreeMap<RotationId, BTreeSet<PeerKey>> = BTreeMap::new();
    let started = |rotation: &RotationFacts| {
        rotation
            .groups
            .iter()
            .any(|group| group.target.is_some_and(|key| starting.contains(&key)))
    };
    let mut steps = Steps::default();
    let mut marking: BTreeSet<(PeerKey, AddressId)> = BTreeSet::new();
    // Places of `marking` that take room the model does not use yet.
    let mut planned = 0;
    for rotation in rotations.iter().filter(|rotation| !started(rotation)) {
        let Some(&source) = own.get(&rotation.source) else {
            continue;
        };
        let entries = rotation.groups.iter().flat_map(|group| {
            group
                .contacts
                .iter()
                .map(move |entry| (group.target, entry))
        });
        for (target, &(key, progress)) in entries {
            // A move of a contact that is blocked or gone by now is cut from the old
            // address: the acceptance overtook the cancel. Only the records that this
            // move concerns are asked, not another contact that holds the key.
            let abandoned = progress == Progress::Moved && {
                let here = records.get(source, key).into_iter();
                let on = target.into_iter();
                let mut concerned = here.chain(on.flat_map(|to| admission.moved_on(to, key)));
                concerned.all(|record| record.trust() == TrustState::Blocked)
            };
            if !(matches!(progress, Progress::Cut | Progress::MovedCut) || abandoned)
                || model.cut_state(source, key).is_some()
                || marking.contains(&(key, source))
            {
                continue;
            }
            // What the command covers: the key and every key of a record that holds it.
            let covered: BTreeSet<(PeerKey, AddressId)> = records
                .holding(key)
                .flat_map(|record| record.keys().keys().iter().copied())
                .chain([key])
                .map(|held| (held, source))
                .collect();
            let new = covered
                .iter()
                .filter(|&&(held, address)| {
                    model.cut_state(address, held).is_none() && !marking.contains(&(held, address))
                })
                .count();
            if planned + new > model.cut_room() {
                steps.unmarked.push((source, key));
                continue;
            }
            planned += new;
            marking.extend(covered);
            steps.commands.push(Command::CutKey {
                address: source,
                key,
            });
        }
    }
    let marked = |address: AddressId, key: PeerKey| {
        model.is_cut(address, key) || marking.contains(&(key, address))
    };
    for rotation in rotations {
        let source = own.get(&rotation.source).copied();
        let record = |key: PeerKey| source.and_then(|address| records.get(address, key));
        if started(rotation) {
            for &(key, _) in rotation.groups.iter().flat_map(|group| &group.contacts) {
                if let Some(record) = record(key) {
                    seen.entry(record.id()).or_default().leave = true;
                }
            }
            continue;
        }
        for group in &rotation.groups {
            let target = group
                .target
                .and_then(|key| own.get(&key).map(|&address| (key, address)));
            for &(key, progress) in &group.contacts {
                let found = record(key);
                // The key, or another one of its record there, is cut from the source.
                let cut = source.is_some_and(|address| {
                    let others = found.into_iter().flat_map(|record| record.keys().keys());
                    std::iter::once(&key)
                        .chain(others)
                        .any(|&held| marked(address, held))
                });
                if cut {
                    match progress {
                        // The SDK cuts only what was offered.
                        Progress::Planned => {
                            cancels.entry(rotation.id).or_default().insert(key);
                        }
                        Progress::Offered | Progress::WindowClosed | Progress::Moved => {
                            steps.calls.push(Call::Cut {
                                rotation: rotation.id,
                                contact: key,
                            });
                        }
                        Progress::Cancelled | Progress::Cut | Progress::MovedCut => {}
                    }
                }
                let Some(record) = found else {
                    // Removed, or its source is gone.
                    if progress.is_pending() && !cut {
                        cancels.entry(rotation.id).or_default().insert(key);
                    }
                    continue;
                };
                let current = key == record.keys().current();
                let seen = seen.entry(record.id()).or_default();
                match progress {
                    Progress::Planned | Progress::Offered if cut => {}
                    Progress::Planned | Progress::Offered => match target {
                        Some((target, _))
                            if record.trust() == TrustState::Accepted
                                && !rotation.never_offered(progress) =>
                        {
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
    }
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
            if record.trust() != TrustState::Accepted {
                continue;
            }
            let keys = record.keys().keys();
            let count = held.entry(to).or_default();
            let taken = keys
                .iter()
                .any(|&key| records.get(to, key).is_some() || arriving.contains(&(to, key)));
            if taken || *count >= MAX_CONTACTS_PER_ADDRESS {
                steps.refused.push(Refused {
                    contact,
                    target: to,
                    reason: if taken {
                        MoveRefusal::KeyTaken
                    } else {
                        MoveRefusal::TargetFull
                    },
                });
                continue;
            }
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
    // Nothing is worth remembering of a removed source, or of entries that are all cancelled
    // and that no cut keeps: the user may still let a cut contact back. One that was let
    // back holds its key as cut in the journal, which would refuse it every later change:
    // its rotation is dropped once no other entry is worth remembering either, and until
    // then the cut alone is lifted.
    let (dropped, kept): (Vec<&RotationFacts>, Vec<&RotationFacts>) = rotations
        .iter()
        .filter(|rotation| !started(rotation))
        .partition(|rotation| {
            let cancelled = cancels.get(&rotation.id);
            let entries = || rotation.groups.iter().flat_map(|group| &group.contacts);
            let source = own.get(&rotation.source).copied();
            source.is_none_or(|source| {
                let lifted = |key: PeerKey| model.cut_state(source, key) == Some(CutState::LetBack);
                // Also once its cut was lifted in the journal.
                let freed = entries().any(|&(key, progress)| {
                    matches!(progress, Progress::Cut | Progress::Cancelled) && lifted(key)
                });
                entries().all(|&(key, progress)| {
                    !marked(source, key)
                        && match progress {
                            Progress::Cancelled => true,
                            Progress::Cut => lifted(key),
                            // Its offer ran out: nothing of it is lost with a let back.
                            Progress::WindowClosed if freed => true,
                            _ => cancelled.is_some_and(|keys| keys.contains(&key)),
                        }
                })
            })
        });
    let mut lifts = Vec::new();
    for rotation in kept {
        let Some(&source) = own.get(&rotation.source) else {
            continue;
        };
        for &(key, progress) in rotation.groups.iter().flat_map(|group| &group.contacts) {
            // A key that this run marks again is not lifted.
            if progress == Progress::Cut
                && model.cut_state(source, key) == Some(CutState::LetBack)
                && !marked(source, key)
            {
                lifts.push(Call::Lift {
                    rotation: rotation.id,
                    contact: key,
                });
            }
        }
    }
    let forgets = dropped.iter().map(|rotation| Call::Forget {
        rotation: rotation.id,
    });
    let cuts = std::mem::take(&mut steps.calls);
    steps.calls = cancels
        .into_iter()
        .map(|(rotation, contacts)| Call::Cancel {
            rotation,
            contacts: contacts.into_iter().collect(),
        })
        .chain(cuts)
        .chain(lifts)
        .chain(forgets)
        .chain(reoffers)
        .collect();
    steps
}
