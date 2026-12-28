//! Every refusal of a stored snapshot.

use super::errors::{
    ADDRESS_A, accept, add_address, add_contact, addr_key, cid, contact_key, conv, label, name,
    want,
};
use crate::core::Language;
use crate::core::contacts::{ContactPhase, ContactSnapshot, DEFAULT_KEY_LIMIT, TrustState};
use crate::core::state::{
    AddressId, AddressSnapshot, Change, Command, Model, ModelError, RunState, SNAPSHOT_VERSION,
    Snapshot,
};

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
        spent: Vec::new(),
        offered: None,
    }
}
fn address_snapshot(id: u64, key_index: u8, store: &str) -> AddressSnapshot {
    AddressSnapshot {
        id: AddressId::new(id),
        label: name("Address"),
        key: addr_key(key_index),
        key_label: label(store),
        wanted: RunState::Stopped,
        requests_on: true,
    }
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
            key_limit: DEFAULT_KEY_LIMIT,
            addresses: pair.to_vec(),
            contacts: vec![],
            cuts: vec![],
            rotations_expected: false,
            router_mapping: false,
            language: None,
            requests: Vec::new(),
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

#[test]
fn router_mapping_is_off_by_default_and_kept_by_a_snapshot() {
    let mut model = Model::empty();
    assert!(!model.router_mapping());
    let set = Command::SetRouterMapping { on: true };
    let changes = vec![Change::RouterMapping { on: true }];
    assert_eq!(model.apply(set.clone()), Ok(changes));
    assert_eq!(model.apply(set), Ok(Vec::new()));
    let restored = Model::from_snapshot(model.snapshot()).expect("the snapshot is valid");
    assert!(restored.router_mapping());
}

#[test]
fn the_language_is_not_chosen_by_default_and_kept_by_a_snapshot() {
    let mut model = Model::empty();
    assert_eq!(model.language(), None);
    for language in [Language::Ru, Language::He, Language::En] {
        let set = Command::SetLanguage { language };
        let changes = vec![Change::Language { language }];
        assert_eq!(model.apply(set.clone()), Ok(changes));
        assert_eq!(model.apply(set), Ok(Vec::new()));
        let restored = Model::from_snapshot(model.snapshot()).expect("the snapshot is valid");
        assert_eq!(restored.language(), Some(language));
    }
}
