//! The followed key, the key that makes room for it, and the room of a new rotation.

use super::super::{KeysFull, Progress, TargetRefusal, check_target, has_room, key_to_evict};
use super::{
    SOURCE, TARGET, add_accepted, add_key, add_pending, cid, key, own, rotation, set_current, step,
    with_addresses,
};
use crate::core::state::{Command, Model};

#[test]
fn a_target_that_is_an_own_key_or_another_contacts_is_refused() {
    let mut model = with_addresses(&[SOURCE, TARGET]);
    add_accepted(&mut model, SOURCE, 1, 1);
    add_pending(&mut model, TARGET, 2, 2);
    // The same person on another address already has the new key.
    add_accepted(&mut model, TARGET, 3, 1);
    add_key(&mut model, 3, 5);
    let check = |old, target| check_target(&model, key(old), target);
    assert_eq!(check(1, own(TARGET)), Err(TargetRefusal::OwnKey));
    assert_eq!(check(1, key(2)), Err(TargetRefusal::OtherContact));
    assert_eq!(check(2, key(5)), Err(TargetRefusal::OtherContact));
    assert_eq!(check(1, key(5)), Ok(()));
    assert_eq!(check(1, key(7)), Ok(()));
}

/// Contact 1 holds keys 1 to `count`; key 1 is current.
fn holding(count: u64) -> Model {
    let mut model = with_addresses(&[SOURCE]);
    add_accepted(&mut model, SOURCE, 1, 1);
    for index in 2..=count {
        add_key(&mut model, 1, index);
    }
    model
}

fn evicted(
    model: &Model,
    entries: &[(u64, Progress)],
    old: u64,
    new: u64,
) -> Result<Option<shaar::PeerKey>, KeysFull> {
    let rotations = [rotation(1, SOURCE, TARGET, entries)];
    let record = model.contact(cid(1)).unwrap();
    key_to_evict(model, &rotations, record, key(old), key(new))
}

#[test]
fn only_a_full_record_that_lacks_the_new_key_loses_one() {
    assert_eq!(evicted(&holding(7), &[], 1, 100), Ok(None));
    assert_eq!(evicted(&holding(8), &[], 1, 8), Ok(None));
    assert_eq!(evicted(&holding(8), &[], 1, 100), Ok(Some(key(2))));
}

#[test]
fn the_oldest_key_that_nothing_uses_goes() {
    let mut model = holding(8);
    // Neither the current key nor the old one.
    assert_eq!(evicted(&model, &[], 2, 100), Ok(Some(key(3))));
    set_current(&mut model, 1, 2);
    assert_eq!(evicted(&model, &[], 2, 100), Ok(Some(key(1))));
    let named = [
        (1, Progress::Moved),
        (3, Progress::Cut),
        (4, Progress::Offered),
        (5, Progress::Planned),
        (6, Progress::MovedCut),
        (7, Progress::WindowClosed),
        (8, Progress::Cancelled),
    ];
    assert_eq!(evicted(&model, &named, 2, 100), Ok(Some(key(7))));
    assert_eq!(evicted(&model, &named[..5], 2, 100), Ok(Some(key(7))));
    // A cancelled entry uses its key no more.
    let mut offered = named;
    offered[5] = (7, Progress::Offered);
    assert_eq!(evicted(&model, &offered, 2, 100), Ok(Some(key(8))));
}

#[test]
fn a_record_whose_keys_are_all_used_has_no_room() {
    let model = holding(8);
    let named: Vec<(u64, Progress)> = (2..=8).map(|held| (held, Progress::Moved)).collect();
    assert_eq!(evicted(&model, &named, 1, 100), Err(KeysFull));
}

#[test]
fn the_model_key_limit_is_the_full_mark() {
    let mut model = holding(2);
    step(&mut model, Command::SetKeyLimit { limit: 2 });
    assert_eq!(evicted(&model, &[], 1, 100), Ok(Some(key(2))));
}

#[test]
fn room_is_counted_for_live_and_for_all_addresses() {
    let one = with_addresses(&[1]);
    assert!(has_room(&one, 7, 8, 1));
    assert!(!has_room(&one, 8, 8, 1));
    assert!(has_room(&one, 1, 8, 7));
    assert!(!has_room(&one, 1, 8, 8));
    assert!(!has_room(&one, usize::MAX, 8, 1));
    let numbers: Vec<u64> = (1..=31).collect();
    let many = with_addresses(&numbers);
    assert!(has_room(&many, 0, 64, 1));
    assert!(!has_room(&many, 0, 64, 2));
    assert!(!has_room(&many, 0, 64, usize::MAX));
}
