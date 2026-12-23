//! The rules of a key change: each row of reconciliation, the admitted sets, the followed
//! key and the room.

mod admit;
mod cuts;
mod follow;
mod rows;

use shaar::PeerKey;
use shaar::identity::Identity;

use super::{Call, GroupFacts, Progress, RotationFacts, Steps, reconcile};
use crate::core::DisplayName;
use crate::core::contacts::{ContactId, ConversationId, KeyLabel, TrustState};
use crate::core::state::{AddressId, Command, Model};

/// The numbers of the addresses that the cases use.
const SOURCE: u64 = 1;
const TARGET: u64 = 2;
const THIRD: u64 = 3;

fn seeded(space: u8, index: u64) -> PeerKey {
    let mut seed = [0u8; 32];
    seed[..4].copy_from_slice(&[b'R', b'O', b'T', space]);
    seed[4..12].copy_from_slice(&index.to_be_bytes());
    PeerKey::of(&Identity::from_seed(seed))
}

/// The key of address `number`, whether the model holds that address or not.
fn own(number: u64) -> PeerKey {
    seeded(1, number)
}

fn key(index: u64) -> PeerKey {
    seeded(2, index)
}

fn keys(indexes: &[u64]) -> Vec<PeerKey> {
    let mut keys: Vec<PeerKey> = indexes.iter().map(|&index| key(index)).collect();
    keys.sort_unstable();
    keys
}

fn cid(number: u64) -> ContactId {
    ContactId::new(number)
}

fn at(number: u64) -> AddressId {
    AddressId::new(number)
}

fn step(model: &mut Model, command: Command) {
    model.apply(command).expect("the command is accepted");
}

fn with_addresses(numbers: &[u64]) -> Model {
    let mut model = Model::empty();
    for &number in numbers {
        let command = Command::AddAddress {
            id: at(number),
            label: DisplayName::new("Address").unwrap(),
            key: own(number),
            key_label: KeyLabel::new(&format!("store-{number}")).unwrap(),
        };
        step(&mut model, command);
    }
    model
}

/// A pending contact `id` of `address` that holds key `held`.
fn add_pending(model: &mut Model, address: u64, id: u64, held: u64) {
    let command = Command::AddContact {
        id: cid(id),
        address: at(address),
        conversation: ConversationId::new(id),
        name: DisplayName::new("Contact").unwrap(),
        key: key(held),
    };
    step(model, command);
}

fn set_trust(model: &mut Model, id: u64, trust: TrustState) {
    let contact = cid(id);
    step(model, Command::SetTrust { contact, trust });
}

fn add_accepted(model: &mut Model, address: u64, id: u64, held: u64) {
    add_pending(model, address, id, held);
    set_trust(model, id, TrustState::Accepted);
}

fn add_key(model: &mut Model, id: u64, held: u64) {
    let command = Command::AddKey {
        contact: cid(id),
        key: key(held),
    };
    step(model, command);
}

fn set_current(model: &mut Model, id: u64, held: u64) {
    let command = Command::SetCurrentKey {
        contact: cid(id),
        key: key(held),
    };
    step(model, command);
}

fn redirect(model: &mut Model, id: u64) {
    step(model, Command::BeginRedirect { contact: cid(id) });
}

fn confirm(model: &mut Model, id: u64, target: u64) {
    let command = Command::ConfirmRotation {
        contact: cid(id),
        target: at(target),
    };
    step(model, command);
}

/// One rotation of one group.
fn rotation(id: u8, source: u64, target: u64, contacts: &[(u64, Progress)]) -> RotationFacts {
    RotationFacts {
        id: [id; 16],
        source: own(source),
        lapsed: false,
        groups: vec![GroupFacts {
            target: Some(own(target)),
            contacts: contacts
                .iter()
                .map(|&(held, progress)| (key(held), progress))
                .collect(),
        }],
    }
}

fn cancel_entries(rotations: &mut [RotationFacts], id: [u8; 16], cancelled: &[PeerKey]) {
    for found in rotations.iter_mut().filter(|found| found.id == id) {
        for group in &mut found.groups {
            for (contact, progress) in &mut group.contacts {
                if cancelled.contains(contact) {
                    *progress = Progress::Cancelled;
                }
            }
        }
    }
}

fn cut_entry(rotations: &mut [RotationFacts], id: [u8; 16], cut: PeerKey) {
    for found in rotations.iter_mut().filter(|found| found.id == id) {
        for group in &mut found.groups {
            for (contact, progress) in &mut group.contacts {
                if *contact == cut {
                    *progress = match progress {
                        Progress::Moved => Progress::MovedCut,
                        _ => Progress::Cut,
                    };
                }
            }
        }
    }
}

/// Does what the owner and the SDK would do with `steps`.
fn apply(model: &mut Model, rotations: &mut Vec<RotationFacts>, steps: &Steps) {
    for command in &steps.commands {
        step(model, command.clone());
    }
    for call in &steps.calls {
        match call {
            Call::Cancel { rotation, contacts } => {
                cancel_entries(rotations, *rotation, contacts);
            }
            Call::Cut { rotation, contact } => cut_entry(rotations, *rotation, *contact),
            Call::Lift { rotation, contact } => cancel_entries(rotations, *rotation, &[*contact]),
            Call::Reoffer {
                contact,
                target,
                replaces,
            } => {
                let record = model.contact(*contact).expect("the contact is there");
                let source = model.address(record.address()).expect("its address");
                rotations.push(RotationFacts {
                    id: [200; 16],
                    source: source.key(),
                    lapsed: false,
                    groups: vec![GroupFacts {
                        target: Some(*target),
                        contacts: vec![(record.keys().current(), Progress::Planned)],
                    }],
                });
                for &(rotation, held) in replaces {
                    cancel_entries(rotations, rotation, &[held]);
                }
            }
            Call::Forget { rotation } => rotations.retain(|found| found.id != *rotation),
        }
    }
}

/// Reconciles once and applies the result.
fn run(model: &mut Model, rotations: &mut Vec<RotationFacts>) -> Steps {
    let steps = reconcile(model, rotations, &[]);
    apply(model, rotations, &steps);
    assert_eq!(model.check(), Ok(()));
    steps
}

/// [`run`], then checks that nothing is left to do.
fn settle(model: &mut Model, rotations: &mut Vec<RotationFacts>) -> Steps {
    let steps = run(model, rotations);
    let next = reconcile(model, rotations, &[]);
    assert!(next.is_empty(), "{next:?}");
    steps
}

#[test]
fn only_a_cancel_or_a_cut_of_the_rotation_keeps_an_advance_back() {
    let steps = Steps {
        calls: vec![
            Call::Cut {
                rotation: [1; 16],
                contact: key(1),
            },
            Call::Cancel {
                rotation: [2; 16],
                contacts: keys(&[2]),
            },
            Call::Lift {
                rotation: [3; 16],
                contact: key(3),
            },
            Call::Forget { rotation: [3; 16] },
        ],
        ..Steps::default()
    };
    assert!(steps.keeps_out([1; 16]) && steps.keeps_out([2; 16]));
    assert!(!steps.keeps_out([3; 16]) && !steps.keeps_out([4; 16]));
}
