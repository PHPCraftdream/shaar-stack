//! The key set of one contact: dial order, removal, the key limit and a walk over keys.

use super::errors::{
    ADDRESS_A, accept, add_address, add_contact, addr_key, cid, contact_key, refuse, step,
};
use crate::core::contacts::{DEFAULT_KEY_LIMIT, MAX_KEYS_PER_CONTACT};
use crate::core::state::{Change, Command, Model, ModelError};
use shaar::PeerKey;

/// One address and one contact that holds key 1.
fn one_contact() -> Model {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    model
}
fn add(index: u16) -> Command {
    Command::AddKey {
        contact: cid(1),
        key: contact_key(index),
    }
}
fn remove(index: u16) -> Command {
    Command::RemoveKey {
        contact: cid(1),
        key: contact_key(index),
    }
}
fn current(index: u16) -> Command {
    Command::SetCurrentKey {
        contact: cid(1),
        key: contact_key(index),
    }
}
fn limit(limit: usize) -> Command {
    Command::SetKeyLimit { limit }
}
fn order(model: &Model) -> Vec<PeerKey> {
    model.contact(cid(1)).unwrap().keys().dial_order()
}
fn key_count(model: &Model) -> usize {
    model.contact(cid(1)).unwrap().keys().key_count()
}
fn keys_of(indexes: &[u16]) -> Vec<PeerKey> {
    indexes.iter().map(|index| contact_key(*index)).collect()
}

#[test]
fn the_dial_order_is_the_current_key_then_the_others_newest_first() {
    let mut model = one_contact();
    assert_eq!(order(&model), keys_of(&[1]));
    let table: [(Command, &[u16]); 8] = [
        (add(2), &[1, 2]),
        (add(3), &[1, 3, 2]),
        (add(4), &[1, 4, 3, 2]),
        (current(3), &[3, 4, 2, 1]),
        (current(4), &[4, 3, 2, 1]),
        (remove(2), &[4, 3, 1]),
        (add(2), &[4, 2, 3, 1]),
        (current(1), &[1, 2, 4, 3]),
    ];
    for (command, expected) in table {
        step(&mut model, command);
        assert_eq!(order(&model), keys_of(expected));
    }
}

#[test]
fn removing_the_current_or_an_unknown_key_is_refused() {
    let mut model = one_contact();
    assert_eq!(refuse(&mut model, remove(1)), ModelError::CurrentKey);
    step(&mut model, add(2));
    assert_eq!(refuse(&mut model, remove(1)), ModelError::CurrentKey);
    assert_eq!(refuse(&mut model, remove(9)), ModelError::UnknownKey);
    assert_eq!(
        refuse(
            &mut model,
            Command::RemoveKey {
                contact: cid(7),
                key: contact_key(1),
            },
        ),
        ModelError::UnknownContact(cid(7))
    );
    accept(&mut model, cid(1));
    step(&mut model, Command::BeginRedirect { contact: cid(1) });
    assert_eq!(
        refuse(&mut model, remove(2)),
        ModelError::PhaseConflict(cid(1))
    );
    step(&mut model, Command::CancelRedirect { contact: cid(1) });
    assert_eq!(
        model.apply(remove(2)),
        Ok(vec![Change::ContactKeyRemoved {
            contact: cid(1),
            key: contact_key(2),
        }])
    );
    assert_eq!(model.check(), Ok(()));
    assert_eq!(refuse(&mut model, remove(2)), ModelError::UnknownKey);
    // The removed key is free again, also for another contact.
    add_contact(&mut model, ADDRESS_A, 2, 2);
}

#[test]
fn the_default_limit_takes_eight_keys_and_refuses_a_ninth() {
    let mut model = one_contact();
    assert_eq!(DEFAULT_KEY_LIMIT, 8);
    assert_eq!(model.key_limit(), DEFAULT_KEY_LIMIT);
    for index in 2..=8 {
        step(&mut model, add(index));
    }
    assert_eq!(key_count(&model), 8);
    assert_eq!(refuse(&mut model, add(9)), ModelError::TooManyKeys);
    step(&mut model, remove(2));
    step(&mut model, add(9));
}

#[test]
fn the_highest_limit_takes_sixteen_keys_and_nothing_sets_it_higher() {
    let mut model = one_contact();
    assert_eq!(MAX_KEYS_PER_CONTACT, 16);
    for refused in [0, 17, usize::MAX] {
        assert_eq!(
            refuse(&mut model, limit(refused)),
            ModelError::InvalidKeyLimit
        );
    }
    assert_eq!(
        model.apply(limit(16)),
        Ok(vec![Change::KeyLimit { limit: 16 }])
    );
    assert_eq!(model.apply(limit(16)), Ok(Vec::new()));
    for index in 2..=16 {
        step(&mut model, add(index));
    }
    assert_eq!(key_count(&model), 16);
    assert_eq!(refuse(&mut model, add(17)), ModelError::TooManyKeys);
    // The limit never drops below the keys a contact holds.
    assert_eq!(refuse(&mut model, limit(15)), ModelError::TooManyKeys);
    step(&mut model, remove(16));
    step(&mut model, limit(15));
    assert_eq!(model.key_limit(), 15);
}

#[test]
fn an_own_key_and_a_key_of_another_contact_are_refused() {
    let mut model = one_contact();
    add_contact(&mut model, ADDRESS_A, 2, 2);
    assert_eq!(
        refuse(
            &mut model,
            Command::AddKey {
                contact: cid(1),
                key: addr_key(1),
            },
        ),
        ModelError::OwnKey
    );
    assert_eq!(refuse(&mut model, add(2)), ModelError::DuplicateKey);
    assert_eq!(order(&model), keys_of(&[1]));
}

#[test]
fn the_planner_is_given_the_current_key_only() {
    let mut model = one_contact();
    accept(&mut model, cid(1));
    step(&mut model, add(2));
    step(&mut model, add(3));
    step(&mut model, current(2));
    let input = model.rotation_input(ADDRESS_A, &[cid(1)]).unwrap();
    assert_eq!(input.chosen(), keys_of(&[2]));
    assert_eq!(input.contacts().len(), 1);
    assert_eq!(input.contacts()[0].key, contact_key(2));
}

#[test]
fn a_snapshot_keeps_the_limit_and_one_over_it_is_refused() {
    let mut model = one_contact();
    step(&mut model, limit(16));
    for index in 2..=12 {
        step(&mut model, add(index));
    }
    step(&mut model, current(5));
    let snapshot = model.snapshot();
    assert_eq!(snapshot.key_limit, 16);
    assert_eq!(Model::from_snapshot(snapshot.clone()), Ok(model));
    for (value, error) in [
        (11, ModelError::TooManyKeys),
        (DEFAULT_KEY_LIMIT, ModelError::TooManyKeys),
        (0, ModelError::InvalidKeyLimit),
        (17, ModelError::InvalidKeyLimit),
    ] {
        let mut broken = snapshot.clone();
        broken.key_limit = value;
        assert_eq!(Model::from_snapshot(broken), Err(error));
    }
    let mut broken = snapshot;
    broken.contacts[0].keys = keys_of(&(1..=17).collect::<Vec<u16>>());
    assert_eq!(Model::from_snapshot(broken), Err(ModelError::TooManyKeys));
}

#[test]
fn a_walk_over_a_small_key_pool_keeps_the_dial_order_sound() {
    let mut model = one_contact();
    add_contact(&mut model, ADDRESS_A, 2, 2);
    let mut state = 0x006B_6579_2026_1222_u64;
    let mut below = |bound: u64| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (state >> 33) % bound
    };
    let mut removed = 0;
    for _ in 0..600 {
        let contact = cid(1 + below(2) as u16);
        let key = contact_key(1 + below(6) as u16);
        let command = match below(4) {
            0 => Command::AddKey { contact, key },
            1 => Command::RemoveKey { contact, key },
            2 => Command::SetCurrentKey { contact, key },
            _ => limit(1 + below(5) as usize),
        };
        let before = model.clone();
        match model.apply(command) {
            Ok(changes) => {
                removed += changes
                    .iter()
                    .filter(|change| matches!(change, Change::ContactKeyRemoved { .. }))
                    .count();
            }
            Err(_) => assert_eq!(model, before),
        }
        assert_eq!(model.check(), Ok(()));
        for held in model.contacts_of(ADDRESS_A) {
            let keys = held.keys();
            let order = keys.dial_order();
            assert_eq!(order[0], keys.current());
            assert_eq!(order.len(), keys.key_count());
            // Each held key once; after the current one, strictly newer before older.
            let ages: Vec<usize> = order
                .iter()
                .map(|key| keys.keys().iter().position(|own| own == key).unwrap())
                .collect();
            assert!(ages[1..].windows(2).all(|pair| pair[0] > pair[1]));
            assert!(!order[1..].contains(&order[0]));
        }
    }
    assert!(removed > 0, "the walk must remove at least one key");
}
