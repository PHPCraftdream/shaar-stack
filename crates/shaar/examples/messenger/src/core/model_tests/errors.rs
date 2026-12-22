use crate::core::DisplayName;
use crate::core::contacts::{
    ContactId, ContactPhase, ContactSnapshot, ConversationId, KeyLabel, MAX_CONTACTS_PER_ADDRESS,
    MAX_KEYS_PER_CONTACT, TrustState,
};
use crate::core::state::{
    AddressId, AddressSnapshot, Command, MAX_ADDRESSES, Model, ModelError, RunState,
    SNAPSHOT_VERSION, Snapshot,
};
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
fn contact_key(index: u16) -> PeerKey {
    let space = u8::try_from(index >> 8).unwrap();
    let low = u8::try_from(index & 0xFF).unwrap();
    key(0x20 + space, low)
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
const ADDRESS_A: AddressId = AddressId::new(1);
const ADDRESS_B: AddressId = AddressId::new(2);

fn step(model: &mut Model, command: Command) {
    model.apply(command).expect("the command must apply");
    assert_eq!(model.check(), Ok(()));
}
fn refuse(model: &mut Model, command: Command) -> ModelError {
    let before = model.clone();
    let error = model
        .apply(command)
        .expect_err("the command must be refused");
    assert_eq!(
        model, before,
        "a refused command leaves the model unchanged"
    );
    assert_eq!(model.check(), Ok(()));
    error
}
fn add_address(model: &mut Model, id: AddressId, key_index: u8) {
    let store = format!("store-{}", id.get());
    step(
        model,
        Command::AddAddress {
            id,
            label: name("Address"),
            key: addr_key(key_index),
            key_label: label(&store),
        },
    );
}
fn add_contact(model: &mut Model, address: AddressId, index: u16, key_index: u16) {
    step(
        model,
        Command::AddContact {
            id: cid(index),
            address,
            conversation: conv(index),
            name: name("Contact"),
            key: contact_key(key_index),
        },
    );
}
fn accept(model: &mut Model, contact: ContactId) {
    step(
        model,
        Command::SetTrust {
            contact,
            trust: TrustState::Accepted,
        },
    );
}
fn want(model: &mut Model, address: AddressId, wanted: RunState) {
    step(model, Command::SetWanted { address, wanted });
}
fn observe(model: &mut Model, address: AddressId, serving: ServingState) {
    step(model, Command::ObserveServing { address, serving });
}
fn set_trust(model: &mut Model, contact: ContactId, trust: TrustState) -> Result<(), ModelError> {
    model.apply(Command::SetTrust { contact, trust })
}
fn fresh_request<'a>(
    source: PeerKey,
    contacts: &'a [shaar::Contact],
    chosen: &'a [shaar::PeerKey],
    targets: &'a [shaar::RotationTarget],
) -> shaar::RotationRequest<'a> {
    shaar::RotationRequest {
        source,
        contacts,
        chosen,
        grouping: shaar::Grouping::OneNewKey,
        targets,
        bounds: shaar::RotationBounds::DEFAULT,
    }
}
fn snap_contact(id: u16, conversation: u16, key_index: u16) -> ContactSnapshot {
    ContactSnapshot {
        id: cid(id),
        conversation: conv(conversation),
        address: ADDRESS_A,
        name: name("Ada"),
        keys: vec![contact_key(key_index)],
        current: contact_key(key_index),
        trust: TrustState::Accepted,
        phase: ContactPhase::Active,
    }
}
fn address_snapshot(id: u64, key_index: u8, store: &str) -> AddressSnapshot {
    AddressSnapshot {
        id: AddressId::new(id),
        label: name("Address"),
        key: addr_key(key_index),
        key_label: label(store),
        wanted: RunState::Stopped,
    }
}

#[test]
fn too_many_addresses() {
    let mut model = Model::empty();
    for index in 1..=32u8 {
        add_address(&mut model, AddressId::new(u64::from(index)), index);
    }
    assert_eq!(model.addresses().count(), MAX_ADDRESSES);
    let error = refuse(
        &mut model,
        Command::AddAddress {
            id: AddressId::new(33),
            label: name("Address"),
            key: addr_key(33),
            key_label: label("store-33"),
        },
    );
    assert_eq!(error, ModelError::TooManyAddresses);
}

#[test]
fn too_many_contacts_per_address() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    for index in 0..=255u16 {
        add_contact(&mut model, ADDRESS_A, index, index);
    }
    let error = refuse(
        &mut model,
        Command::AddContact {
            id: cid(256),
            address: ADDRESS_A,
            conversation: conv(256),
            name: name("Contact"),
            key: contact_key(256),
        },
    );
    assert_eq!(error, ModelError::TooManyContacts);
    assert_eq!(
        model.contacts_of(ADDRESS_A).count(),
        MAX_CONTACTS_PER_ADDRESS
    );
}

#[test]
fn unknown_address_is_refused_everywhere() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    let cases = [
        Command::RenameAddress {
            address: ADDRESS_B,
            label: name("Work"),
        },
        Command::SetWanted {
            address: ADDRESS_B,
            wanted: RunState::Running,
        },
        Command::ObserveServing {
            address: ADDRESS_B,
            serving: ServingState::Serving,
        },
        Command::RemoveAddress { address: ADDRESS_B },
        Command::AddContact {
            id: cid(9),
            address: ADDRESS_B,
            conversation: conv(9),
            name: name("Ada"),
            key: contact_key(9),
        },
    ];
    for command in cases {
        assert_eq!(
            refuse(&mut model, command),
            ModelError::UnknownAddress(ADDRESS_B)
        );
    }
    add_contact(&mut model, ADDRESS_A, 1, 1);
    accept(&mut model, cid(1));
    step(&mut model, Command::BeginRedirect { contact: cid(1) });
    let error = refuse(
        &mut model,
        Command::ConfirmRotation {
            contact: cid(1),
            target: ADDRESS_B,
        },
    );
    assert_eq!(error, ModelError::UnknownAddress(ADDRESS_B));
}

#[test]
fn duplicate_address_values_are_refused() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    let attempt = |model: &mut Model, id: AddressId, key_index: u8, store: &str| {
        model.apply(Command::AddAddress {
            id,
            label: name("Address"),
            key: addr_key(key_index),
            key_label: label(store),
        })
    };
    assert_eq!(
        attempt(&mut model, ADDRESS_A, 2, "store-2"),
        Err(ModelError::DuplicateAddressId(ADDRESS_A))
    );
    assert_eq!(
        attempt(&mut model, ADDRESS_B, 1, "store-2"),
        Err(ModelError::DuplicateAddressKey)
    );
    assert_eq!(
        attempt(&mut model, ADDRESS_B, 2, "store-1"),
        Err(ModelError::DuplicateKeyLabel)
    );
    assert_eq!(model.check(), Ok(()));
}

#[test]
fn own_keys_are_refused_in_both_directions() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_address(&mut model, ADDRESS_B, 2);
    let attempt = |model: &mut Model, key: PeerKey| {
        model.apply(Command::AddContact {
            id: cid(1),
            address: ADDRESS_A,
            conversation: conv(1),
            name: name("Ada"),
            key,
        })
    };
    assert_eq!(attempt(&mut model, addr_key(1)), Err(ModelError::OwnKey));
    assert_eq!(attempt(&mut model, addr_key(2)), Err(ModelError::OwnKey));
    add_contact(&mut model, ADDRESS_A, 1, 1);
    let error = refuse(
        &mut model,
        Command::AddKey {
            contact: cid(1),
            key: addr_key(1),
        },
    );
    assert_eq!(error, ModelError::OwnKey);
    let error = refuse(
        &mut model,
        Command::AddAddress {
            id: AddressId::new(3),
            label: name("Address"),
            key: contact_key(1),
            key_label: label("store-3"),
        },
    );
    assert_eq!(error, ModelError::OwnKey);
    assert_eq!(model.check(), Ok(()));
}

#[test]
fn remove_address_requires_a_stopped_address() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    want(&mut model, ADDRESS_A, RunState::Running);
    let live = || ModelError::AddressLive;
    assert_eq!(
        refuse(&mut model, Command::RemoveAddress { address: ADDRESS_A }),
        live()
    );
    want(&mut model, ADDRESS_A, RunState::Stopped);
    observe(&mut model, ADDRESS_A, ServingState::Serving);
    let live = || ModelError::AddressLive;
    assert_eq!(
        refuse(&mut model, Command::RemoveAddress { address: ADDRESS_A }),
        live()
    );
    observe(&mut model, ADDRESS_A, ServingState::Stopped);
    want(&mut model, ADDRESS_A, RunState::Paused);
    let live = || ModelError::AddressLive;
    assert_eq!(
        refuse(&mut model, Command::RemoveAddress { address: ADDRESS_A }),
        live()
    );
    want(&mut model, ADDRESS_A, RunState::Stopped);
    step(&mut model, Command::RemoveAddress { address: ADDRESS_A });
    assert!(model.address(ADDRESS_A).is_none());
}

#[test]
fn duplicate_contact_values_are_refused() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    let attempt = |model: &mut Model, id: u16, conversation: u16, key_index: u16| {
        model.apply(Command::AddContact {
            id: cid(id),
            address: ADDRESS_A,
            conversation: conv(conversation),
            name: name("Ada"),
            key: contact_key(key_index),
        })
    };
    assert_eq!(
        attempt(&mut model, 1, 2, 2),
        Err(ModelError::DuplicateContactId(cid(1)))
    );
    assert_eq!(
        attempt(&mut model, 2, 1, 2),
        Err(ModelError::DuplicateConversation(conv(1)))
    );
    assert_eq!(attempt(&mut model, 3, 3, 1), Err(ModelError::DuplicateKey));
}

#[test]
fn unknown_contact_is_refused_everywhere() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_address(&mut model, ADDRESS_B, 2);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    accept(&mut model, cid(1));
    let cases = [
        Command::RenameContact {
            contact: cid(99),
            name: name("Ada"),
        },
        Command::SetTrust {
            contact: cid(99),
            trust: TrustState::Accepted,
        },
        Command::AddKey {
            contact: cid(99),
            key: contact_key(2),
        },
        Command::SetCurrentKey {
            contact: cid(99),
            key: contact_key(1),
        },
        Command::BeginRedirect { contact: cid(99) },
        Command::CancelRedirect { contact: cid(99) },
        Command::ConfirmRotation {
            contact: cid(99),
            target: ADDRESS_B,
        },
    ];
    for command in cases {
        assert_eq!(
            refuse(&mut model, command),
            ModelError::UnknownContact(cid(99))
        );
    }
}

#[test]
fn unknown_key_and_key_bounds() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    let error = refuse(
        &mut model,
        Command::SetCurrentKey {
            contact: cid(1),
            key: contact_key(99),
        },
    );
    assert_eq!(error, ModelError::UnknownKey);
    for index in 2..=8u16 {
        step(
            &mut model,
            Command::AddKey {
                contact: cid(1),
                key: contact_key(index),
            },
        );
    }
    assert_eq!(
        model.contact(cid(1)).unwrap().keys().key_count(),
        MAX_KEYS_PER_CONTACT
    );
    let error = refuse(
        &mut model,
        Command::AddKey {
            contact: cid(1),
            key: contact_key(9),
        },
    );
    assert_eq!(error, ModelError::TooManyKeys);
    let error = refuse(
        &mut model,
        Command::AddKey {
            contact: cid(1),
            key: contact_key(1),
        },
    );
    assert_eq!(error, ModelError::DuplicateKey);
}

#[test]
fn invalid_trust_transitions() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    for trust in [
        TrustState::Pending,
        TrustState::Accepted,
        TrustState::Blocked,
    ] {
        set_trust(&mut model, cid(1), trust).expect("the trust state applies");
        let same = set_trust(&mut model, cid(1), trust).expect("repeating a trust state applies");
        assert!(same.is_empty(), "repeating {trust:?} must change nothing");
        assert_eq!(model.check(), Ok(()));
    }
    accept(&mut model, cid(1));
    let error = refuse(
        &mut model,
        Command::SetTrust {
            contact: cid(1),
            trust: TrustState::Pending,
        },
    );
    assert_eq!(
        error,
        ModelError::InvalidTrust {
            from: TrustState::Accepted,
            to: TrustState::Pending
        }
    );
    step(
        &mut model,
        Command::SetTrust {
            contact: cid(1),
            trust: TrustState::Blocked,
        },
    );
    let error = refuse(
        &mut model,
        Command::SetTrust {
            contact: cid(1),
            trust: TrustState::Pending,
        },
    );
    assert_eq!(
        error,
        ModelError::InvalidTrust {
            from: TrustState::Blocked,
            to: TrustState::Pending
        }
    );
}

#[test]
fn non_accepted_contacts_are_refused() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    let not_accepted = || ModelError::ContactNotAccepted(cid(1));
    assert_eq!(
        refuse(&mut model, Command::BeginRedirect { contact: cid(1) }),
        not_accepted()
    );
    assert_eq!(
        model.rotation_input(ADDRESS_A, &[cid(1)]),
        Err(not_accepted())
    );
    step(
        &mut model,
        Command::SetTrust {
            contact: cid(1),
            trust: TrustState::Blocked,
        },
    );
    assert_eq!(
        refuse(&mut model, Command::BeginRedirect { contact: cid(1) }),
        not_accepted()
    );
    assert_eq!(
        model.rotation_input(ADDRESS_A, &[cid(1)]),
        Err(not_accepted())
    );
}

#[test]
fn rotation_phase_conflicts() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_address(&mut model, ADDRESS_B, 2);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    accept(&mut model, cid(1));
    let conflict = ModelError::PhaseConflict(cid(1));
    assert_eq!(
        refuse(&mut model, Command::CancelRedirect { contact: cid(1) }),
        conflict
    );
    assert_eq!(
        refuse(
            &mut model,
            Command::ConfirmRotation {
                contact: cid(1),
                target: ADDRESS_B
            }
        ),
        conflict
    );
    step(&mut model, Command::BeginRedirect { contact: cid(1) });
    assert_eq!(
        refuse(&mut model, Command::BeginRedirect { contact: cid(1) }),
        conflict
    );
    let error = refuse(
        &mut model,
        Command::SetTrust {
            contact: cid(1),
            trust: TrustState::Accepted,
        },
    );
    assert_eq!(error, conflict);
    let error = refuse(
        &mut model,
        Command::AddKey {
            contact: cid(1),
            key: contact_key(2),
        },
    );
    assert_eq!(error, conflict);
    let error = refuse(
        &mut model,
        Command::SetCurrentKey {
            contact: cid(1),
            key: contact_key(1),
        },
    );
    assert_eq!(error, conflict);
    step(&mut model, Command::CancelRedirect { contact: cid(1) });
    step(
        &mut model,
        Command::SetTrust {
            contact: cid(1),
            trust: TrustState::Blocked,
        },
    );
}

#[test]
fn confirm_rotation_same_address_and_full_target() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_address(&mut model, ADDRESS_B, 2);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    accept(&mut model, cid(1));
    step(&mut model, Command::BeginRedirect { contact: cid(1) });
    let error = refuse(
        &mut model,
        Command::ConfirmRotation {
            contact: cid(1),
            target: ADDRESS_A,
        },
    );
    assert_eq!(error, ModelError::SameAddress);
    for index in 0..=255u16 {
        step(
            &mut model,
            Command::AddContact {
                id: cid(index + 100),
                address: ADDRESS_B,
                conversation: conv(index + 100),
                name: name("Contact"),
                key: contact_key(index),
            },
        );
    }
    let error = refuse(
        &mut model,
        Command::ConfirmRotation {
            contact: cid(1),
            target: ADDRESS_B,
        },
    );
    assert_eq!(error, ModelError::TooManyContacts);
}

#[test]
fn confirm_rotation_duplicate_key() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_address(&mut model, ADDRESS_B, 2);
    add_contact(&mut model, ADDRESS_B, 50, 50);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    accept(&mut model, cid(1));
    step(
        &mut model,
        Command::AddKey {
            contact: cid(1),
            key: contact_key(50),
        },
    );
    step(&mut model, Command::BeginRedirect { contact: cid(1) });
    let error = refuse(
        &mut model,
        Command::ConfirmRotation {
            contact: cid(1),
            target: ADDRESS_B,
        },
    );
    assert_eq!(error, ModelError::DuplicateKey);
}

#[test]
fn rotation_input_rejects_bad_selections() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_address(&mut model, ADDRESS_B, 2);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    add_contact(&mut model, ADDRESS_A, 2, 2);
    add_contact(&mut model, ADDRESS_A, 3, 3);
    add_contact(&mut model, ADDRESS_A, 4, 4);
    add_contact(&mut model, ADDRESS_B, 5, 5);
    accept(&mut model, cid(2));
    accept(&mut model, cid(3));
    accept(&mut model, cid(5));
    step(&mut model, Command::BeginRedirect { contact: cid(3) });
    step(
        &mut model,
        Command::SetTrust {
            contact: cid(4),
            trust: TrustState::Blocked,
        },
    );
    let empty = model.rotation_input(ADDRESS_B, &[]).unwrap();
    assert_eq!(empty.contacts().len(), 1);
    assert_eq!(empty.contacts()[0].key, contact_key(5));
    assert_eq!(empty.chosen(), &[]);
    assert_eq!(
        model.rotation_input(AddressId::new(9), &[]),
        Err(ModelError::UnknownAddress(AddressId::new(9)))
    );
    assert_eq!(
        model.rotation_input(ADDRESS_A, &[cid(99)]),
        Err(ModelError::UnknownContact(cid(99)))
    );
    assert_eq!(
        model.rotation_input(ADDRESS_A, &[cid(1)]),
        Err(ModelError::ContactNotAccepted(cid(1)))
    );
    assert_eq!(
        model.rotation_input(ADDRESS_A, &[cid(4)]),
        Err(ModelError::ContactNotAccepted(cid(4)))
    );
    assert_eq!(
        model.rotation_input(ADDRESS_A, &[cid(5)]),
        Err(ModelError::ContactNotOnAddress {
            contact: cid(5),
            address: ADDRESS_A
        })
    );
    let doubled = model.rotation_input(ADDRESS_A, &[cid(2), cid(2)]).unwrap();
    assert_eq!(doubled.chosen(), &[contact_key(2), contact_key(2)]);
    let source = model.address(ADDRESS_A).unwrap().key();
    let fresh = [shaar::RotationTarget::Fresh];
    assert_eq!(
        shaar::plan_rotation(&fresh_request(
            source,
            doubled.contacts(),
            doubled.chosen(),
            &fresh,
        )),
        Err(shaar::PlanError::DuplicateContact(1))
    );
    let busy = model.rotation_input(ADDRESS_A, &[cid(3)]).unwrap();
    assert_eq!(busy.contacts().len(), 2);
    assert_eq!(busy.contacts()[0].state, shaar::ContactState::Active);
    assert_eq!(busy.contacts()[1].state, shaar::ContactState::Redirecting);
    assert_eq!(
        shaar::plan_rotation(&fresh_request(
            source,
            busy.contacts(),
            busy.chosen(),
            &fresh,
        )),
        Err(shaar::PlanError::ContactBusy(0))
    );
}

fn base_snapshot() -> Snapshot {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    want(&mut model, ADDRESS_A, RunState::Running);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    accept(&mut model, cid(1));
    model.snapshot()
}

#[test]
fn from_snapshot_refuses_invalid_contacts() {
    let mut broken = base_snapshot();
    broken.version = SNAPSHOT_VERSION + 1;
    assert_eq!(
        Model::from_snapshot(broken),
        Err(ModelError::SnapshotVersion)
    );
    let mut broken = base_snapshot();
    broken.contacts[0].address = AddressId::new(9);
    assert_eq!(
        Model::from_snapshot(broken),
        Err(ModelError::UnknownAddress(AddressId::new(9)))
    );
    let mut broken = base_snapshot();
    broken.contacts.clear();
    for index in 0..=256u16 {
        broken.contacts.push(snap_contact(index, index, index));
    }
    assert_eq!(
        Model::from_snapshot(broken),
        Err(ModelError::TooManyContacts)
    );
    let mut broken = base_snapshot();
    broken.contacts[0].keys = vec![];
    assert_eq!(Model::from_snapshot(broken), Err(ModelError::NoKeys));
    let mut broken = base_snapshot();
    broken.contacts[0].keys = (0..=8u16).map(contact_key).collect();
    broken.contacts[0].current = contact_key(0);
    assert_eq!(Model::from_snapshot(broken), Err(ModelError::TooManyKeys));
    let mut broken = base_snapshot();
    broken.contacts[0].keys = vec![contact_key(1), contact_key(1)];
    assert_eq!(Model::from_snapshot(broken), Err(ModelError::DuplicateKey));
    let mut broken = base_snapshot();
    broken.contacts[0].current = contact_key(2);
    assert_eq!(Model::from_snapshot(broken), Err(ModelError::UnknownKey));
    let mut broken = base_snapshot();
    broken.contacts[0].keys = vec![addr_key(1)];
    broken.contacts[0].current = addr_key(1);
    assert_eq!(Model::from_snapshot(broken), Err(ModelError::OwnKey));
    let mut broken = base_snapshot();
    let mut second = broken.contacts[0].clone();
    second.id = cid(2);
    broken.contacts.push(second);
    assert_eq!(
        Model::from_snapshot(broken),
        Err(ModelError::DuplicateConversation(conv(1)))
    );
    let mut broken = base_snapshot();
    let mut second = broken.contacts[0].clone();
    second.conversation = conv(2);
    second.keys = vec![contact_key(2)];
    second.current = contact_key(2);
    broken.contacts.push(second);
    assert_eq!(
        Model::from_snapshot(broken),
        Err(ModelError::DuplicateContactId(cid(1)))
    );
    let mut broken = base_snapshot();
    let mut second = broken.contacts[0].clone();
    second.id = cid(2);
    second.conversation = conv(2);
    broken.contacts.push(second);
    assert_eq!(Model::from_snapshot(broken), Err(ModelError::DuplicateKey));
    let mut broken = base_snapshot();
    broken.contacts[0].trust = TrustState::Pending;
    broken.contacts[0].phase = ContactPhase::Redirecting;
    assert_eq!(
        Model::from_snapshot(broken),
        Err(ModelError::ContactNotAccepted(cid(1)))
    );
}

#[test]
fn from_snapshot_refuses_too_many_addresses() {
    let mut broken = base_snapshot();
    broken.addresses.clear();
    broken.contacts.clear();
    for id in 1..=33u64 {
        let index = u8::try_from(id).unwrap();
        let store = format!("store-{id}");
        broken.addresses.push(address_snapshot(id, index, &store));
    }
    assert_eq!(
        Model::from_snapshot(broken),
        Err(ModelError::TooManyAddresses)
    );
}

#[test]
fn from_snapshot_refuses_duplicate_addresses() {
    let first = address_snapshot(1, 1, "store-1");
    let same_key = address_snapshot(2, 1, "store-2");
    let same_label = address_snapshot(2, 2, "store-1");
    let same_id = address_snapshot(1, 2, "store-2");
    let pair_case = |pair: [AddressSnapshot; 2]| {
        Model::from_snapshot(Snapshot {
            version: SNAPSHOT_VERSION,
            addresses: pair.to_vec(),
            contacts: vec![],
        })
    };
    assert_eq!(
        pair_case([first.clone(), same_key]),
        Err(ModelError::DuplicateAddressKey)
    );
    assert_eq!(
        pair_case([first.clone(), same_label]),
        Err(ModelError::DuplicateKeyLabel)
    );
    assert_eq!(
        pair_case([first, same_id]),
        Err(ModelError::DuplicateAddressId(ADDRESS_A))
    );
}
