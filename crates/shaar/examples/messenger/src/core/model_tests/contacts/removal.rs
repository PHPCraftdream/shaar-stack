//! Removing individual contacts.

use super::super::errors::{
    ADDRESS_A, accept, add_address, add_contact, cid, contact_key, label, name, refuse, step,
};
use crate::core::contacts::TrustState;
use crate::core::state::{AddressId, Change, Command, Model, ModelError};

fn remove(model: &mut Model, index: u16) -> Result<Vec<Change>, ModelError> {
    model.apply(Command::RemoveContact {
        contact: cid(index),
    })
}

#[test]
fn a_removed_contact_frees_its_ids_and_keys_and_leaves_the_others() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    add_contact(&mut model, ADDRESS_A, 2, 2);
    accept(&mut model, cid(1));
    step(
        &mut model,
        Command::AddKey {
            contact: cid(1),
            key: contact_key(3),
        },
    );
    let other = model.contact(cid(2)).cloned();

    let removed = Change::ContactRemoved { contact: cid(1) };
    assert_eq!(remove(&mut model, 1), Ok(vec![removed]));
    assert_eq!(model.check(), Ok(()));
    assert_eq!(model.contact(cid(1)), None);
    assert_eq!(model.contact(cid(2)).cloned(), other);

    // One key becomes an own address key, the other one returns with the old ids.
    step(
        &mut model,
        Command::AddAddress {
            id: AddressId::new(2),
            label: name("Address"),
            key: contact_key(3),
            key_label: label("store-2"),
        },
    );
    add_contact(&mut model, ADDRESS_A, 1, 1);
}

#[test]
fn pending_and_blocked_contacts_can_be_removed() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    add_contact(&mut model, ADDRESS_A, 2, 2);
    step(
        &mut model,
        Command::SetTrust {
            contact: cid(2),
            trust: TrustState::Blocked,
        },
    );
    for index in [1, 2] {
        assert!(remove(&mut model, index).is_ok());
        assert_eq!(model.check(), Ok(()));
    }
    assert_eq!(model.contacts_of(ADDRESS_A).count(), 0);
}

#[test]
fn removal_is_refused_for_a_redirecting_or_unknown_contact() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    accept(&mut model, cid(1));
    step(&mut model, Command::BeginRedirect { contact: cid(1) });
    let command = Command::RemoveContact { contact: cid(1) };
    assert_eq!(
        refuse(&mut model, command.clone()),
        ModelError::PhaseConflict(cid(1))
    );
    step(&mut model, Command::CancelRedirect { contact: cid(1) });
    step(&mut model, command.clone());
    assert_eq!(
        refuse(&mut model, command),
        ModelError::UnknownContact(cid(1))
    );
}
