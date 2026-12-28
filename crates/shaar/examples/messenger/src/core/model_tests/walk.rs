use crate::core::DisplayName;
use crate::core::contacts::{ContactId, ConversationId, KeyLabel, TrustState};
use crate::core::state::{AddressId, Command, MAX_ADDRESSES, Model, RunState};
use shaar::identity::Identity;
use shaar::{PeerKey, ServingState};

fn key(space: u8, index: u8) -> PeerKey {
    let mut seed = [0u8; 32];
    seed[..5].copy_from_slice(&[b'M', b'O', b'D', space, index]);
    PeerKey::of(&Identity::from_seed(seed))
}
fn addr_key(index: u8) -> PeerKey {
    key(0x10, index)
}
fn contact_key(index: u8) -> PeerKey {
    key(0x20, index)
}
fn name(text: &str) -> DisplayName {
    DisplayName::new(text).unwrap()
}
fn label(text: &str) -> KeyLabel {
    KeyLabel::new(text).unwrap()
}
fn cid(index: u16) -> ContactId {
    ContactId::new(u64::from(index))
}
fn conv(index: u16) -> ConversationId {
    ConversationId::new(u64::from(index))
}

fn pick_address(rng: &mut Rng) -> AddressId {
    AddressId::new(rng.below(6) + 1)
}
fn pick_contact(rng: &mut Rng) -> ContactId {
    cid(u16::try_from(rng.below(8) + 1).unwrap())
}

struct Rng(u64);

impl Rng {
    fn draw(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.draw() % bound
    }
}

fn command(rng: &mut Rng) -> Command {
    const NAMES: [&str; 4] = ["Ada", "Ирина", "דנה", "Oleg"];
    const WANTED: [RunState; 3] = [RunState::Running, RunState::Paused, RunState::Stopped];
    const SERVING: [ServingState; 5] = [
        ServingState::Starting,
        ServingState::Serving,
        ServingState::Paused,
        ServingState::Stopping,
        ServingState::Stopped,
    ];
    const TRUST: [TrustState; 3] = [
        TrustState::Pending,
        TrustState::Accepted,
        TrustState::Blocked,
    ];
    match rng.below(23) {
        0 => Command::AddAddress {
            id: AddressId::new(rng.below(10) + 1),
            label: name(NAMES[rng.below(4) as usize]),
            key: addr_key(rng.below(12) as u8),
            key_label: label(&format!("store-{}", rng.below(12))),
        },
        1 => Command::RenameAddress {
            address: pick_address(rng),
            label: name(NAMES[rng.below(4) as usize]),
        },
        2 => Command::SetWanted {
            address: pick_address(rng),
            wanted: WANTED[rng.below(3) as usize],
        },
        3 => Command::ObserveServing {
            address: pick_address(rng),
            serving: SERVING[rng.below(5) as usize],
        },
        4 => Command::RemoveAddress {
            address: pick_address(rng),
        },
        5 => Command::AddContact {
            id: cid((rng.below(12) + 1) as u16),
            address: pick_address(rng),
            conversation: conv((rng.below(12) + 1) as u16),
            name: name(NAMES[rng.below(4) as usize]),
            key: contact_key(rng.below(20) as u8),
        },
        6 => Command::RenameContact {
            contact: pick_contact(rng),
            name: name(NAMES[rng.below(4) as usize]),
        },
        7 => Command::SetTrust {
            contact: pick_contact(rng),
            trust: TRUST[rng.below(3) as usize],
        },
        8 => Command::AddKey {
            contact: pick_contact(rng),
            key: contact_key(rng.below(20) as u8),
        },
        9 => Command::SetCurrentKey {
            contact: pick_contact(rng),
            key: contact_key(rng.below(20) as u8),
        },
        10 => Command::BeginRedirect {
            contact: pick_contact(rng),
        },
        11 => Command::CancelRedirect {
            contact: pick_contact(rng),
        },
        12 => Command::RemoveContact {
            contact: pick_contact(rng),
        },
        13 => Command::RemoveKey {
            contact: pick_contact(rng),
            key: contact_key(rng.below(20) as u8),
        },
        14 => Command::SetKeyLimit {
            limit: rng.below(19) as usize,
        },
        15 => Command::CutKey {
            address: pick_address(rng),
            key: contact_key(rng.below(20) as u8),
        },
        16 => Command::LetBack {
            address: pick_address(rng),
            key: contact_key(rng.below(20) as u8),
        },
        17 => Command::ExpectRotations,
        18 => Command::SetRequests {
            address: pick_address(rng),
            on: rng.below(2) == 0,
        },
        19 => Command::ObserveRequest {
            address: pick_address(rng),
            key: contact_key(rng.below(24) as u8),
            first: rng.below(1_000_000),
        },
        20 => Command::AcceptRequest {
            contact: cid((rng.below(12) + 13) as u16),
            conversation: conv((rng.below(12) + 13) as u16),
            address: pick_address(rng),
            name: name(NAMES[rng.below(4) as usize]),
            key: contact_key(rng.below(24) as u8),
        },
        21 => Command::RefuseRequest {
            address: pick_address(rng),
            key: contact_key(rng.below(24) as u8),
        },
        _ => Command::ConfirmRotation {
            contact: pick_contact(rng),
            target: pick_address(rng),
        },
    }
}

fn run(seed: u64, steps: usize) -> (Model, usize, usize) {
    let mut model = Model::empty();
    let mut rng = Rng(seed);
    let mut applied = 0;
    let mut refused = 0;
    for _ in 0..steps {
        let before = model.clone();
        let candidate = command(&mut rng);
        match model.apply(candidate) {
            Ok(_) => applied += 1,
            Err(_) => {
                assert_eq!(
                    model, before,
                    "a refused command leaves the model unchanged"
                );
                refused += 1;
            }
        }
        assert_eq!(model.check(), Ok(()));
    }
    (model, applied, refused)
}

#[test]
fn seeded_walk_keeps_every_invariant() {
    let (model, applied, refused) = run(0x5EED_0D12_2026_DEC2, 800);
    assert!(applied > 0, "the walk must apply at least one command");
    assert!(refused > 0, "the walk must refuse at least one command");
    assert!(model.addresses().count() <= MAX_ADDRESSES);
    assert_eq!(model.check(), Ok(()));
    assert_eq!(
        model.snapshot(),
        Model::from_snapshot(model.snapshot()).unwrap().snapshot()
    );
}

#[test]
fn the_same_seed_replays_the_same_model() {
    let first = run(0x00A1_1CE5_2026, 400);
    let second = run(0x00A1_1CE5_2026, 400);
    assert_eq!(first.0, second.0);
    assert_eq!(first.0.snapshot(), second.0.snapshot());
    assert_eq!(first.1, second.1);
    assert_eq!(first.2, second.2);
}

#[test]
fn refusal_while_off_forgets_only_one_row_and_allows_a_fresh_knock() {
    use super::errors::{ADDRESS_A, add_address};
    use crate::core::state::{Change, ModelError};
    let mut model = Model::empty();
    let address = ADDRESS_A;
    let key = contact_key(11);
    add_address(&mut model, address, 1);
    let knock = |model: &mut Model, index, first| {
        model.apply(Command::ObserveRequest {
            address,
            key: contact_key(index),
            first,
        })
    };
    knock(&mut model, 11, 7).unwrap();
    knock(&mut model, 12, 8).unwrap();
    model
        .apply(Command::SetRequests { address, on: false })
        .unwrap();
    let refuse_row = || Command::RefuseRequest { address, key };
    assert_eq!(
        model.apply(refuse_row()),
        Ok(vec![Change::RequestRemoved { address, key }])
    );
    let held = model.address(address).unwrap().requests();
    assert!(!held.is_on());
    assert_eq!(held.first(key), None);
    assert_eq!(held.first(contact_key(12)), Some(8));
    let before = model.clone();
    assert_eq!(model.apply(refuse_row()), Err(ModelError::RequestUnknown));
    assert_eq!(model, before);
    model
        .apply(Command::SetRequests { address, on: true })
        .unwrap();
    assert_eq!(
        knock(&mut model, 11, 9),
        Ok(vec![Change::RequestLogged { address, key }])
    );
    assert_eq!(
        model.address(address).unwrap().requests().first(key),
        Some(9)
    );
}
