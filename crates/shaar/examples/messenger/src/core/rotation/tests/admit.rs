//! The admitted sets: incoming, departed, cut, refused and duplicated contacts.

use shaar::PeerKey;

use super::super::{Admission, Progress, RotationFacts};
use super::{
    SOURCE, TARGET, THIRD, add_accepted, add_key, add_pending, at, cid, confirm, keys, redirect,
    rotation, set_trust, step, with_addresses,
};
use crate::core::contacts::TrustState;
use crate::core::state::{Command, Model};

/// Contact 1 holds keys 1 and 11, contact 2 holds key 2; both on the source.
fn two_contacts() -> Model {
    let mut model = with_addresses(&[SOURCE, TARGET]);
    add_accepted(&mut model, SOURCE, 1, 1);
    add_key(&mut model, 1, 11);
    add_accepted(&mut model, SOURCE, 2, 2);
    model
}

fn departed() -> Model {
    let mut model = two_contacts();
    redirect(&mut model, 1);
    confirm(&mut model, 1, TARGET);
    model
}

fn first(progress: Progress) -> Vec<RotationFacts> {
    vec![rotation(1, SOURCE, TARGET, &[(1, progress)])]
}

fn on(model: &Model, rotations: &[RotationFacts], address: u64) -> Vec<PeerKey> {
    Admission::new(model, rotations)
        .admitted(at(address), |_| true)
        .into_iter()
        .collect()
}

#[test]
fn an_incoming_contact_is_admitted_on_the_target() {
    let model = two_contacts();
    let table: [(Progress, &[u64]); 7] = [
        (Progress::Planned, &[1, 11]),
        (Progress::Offered, &[1, 11]),
        (Progress::Moved, &[1, 11]),
        (Progress::MovedCut, &[1, 11]),
        (Progress::WindowClosed, &[]),
        (Progress::Cancelled, &[]),
        (Progress::Cut, &[]),
    ];
    for (progress, expected) in table {
        let found = on(&model, &first(progress), TARGET);
        assert_eq!(found, keys(expected), "{progress:?}");
    }
    for progress in [Progress::Planned, Progress::Offered] {
        assert_eq!(on(&model, &first(progress), SOURCE), keys(&[1, 2, 11]));
    }
}

#[test]
fn a_planned_entry_of_a_closed_window_brings_nobody() {
    let model = two_contacts();
    let mut rotations = first(Progress::Planned);
    rotations[0].lapsed = true;
    assert_eq!(on(&model, &rotations, TARGET), keys(&[]));
    assert_eq!(on(&model, &rotations, SOURCE), keys(&[1, 2, 11]));
}

#[test]
fn a_departed_contact_keeps_the_old_address() {
    let model = departed();
    let rotations = first(Progress::Moved);
    assert_eq!(on(&model, &rotations, SOURCE), keys(&[1, 2, 11]));
    assert_eq!(on(&model, &rotations, TARGET), keys(&[1, 11]));
}

#[test]
fn a_cut_contact_is_shut_out_of_the_old_address_with_all_its_keys() {
    let stayed = two_contacts();
    assert_eq!(on(&stayed, &first(Progress::Cut), SOURCE), keys(&[2]));
    let rotations = first(Progress::MovedCut);
    for model in [two_contacts(), departed()] {
        assert_eq!(on(&model, &rotations, SOURCE), keys(&[2]));
        assert_eq!(on(&model, &rotations, TARGET), keys(&[1, 11]));
    }
    // Added again on the old address and accepted, it stays out.
    let mut model = departed();
    add_accepted(&mut model, SOURCE, 3, 1);
    add_key(&mut model, 3, 12);
    assert_eq!(on(&model, &rotations, SOURCE), keys(&[2]));
}

#[test]
fn a_blocked_pending_or_unsaved_contact_is_admitted_nowhere() {
    for progress in [Progress::Offered, Progress::Moved] {
        let mut blocked = with_addresses(&[SOURCE, TARGET]);
        add_accepted(&mut blocked, SOURCE, 1, 1);
        set_trust(&mut blocked, 1, TrustState::Blocked);
        let mut pending = with_addresses(&[SOURCE, TARGET]);
        add_pending(&mut pending, SOURCE, 1, 1);
        for model in [blocked, pending] {
            assert_eq!(on(&model, &first(progress), SOURCE), keys(&[]));
            assert_eq!(on(&model, &first(progress), TARGET), keys(&[]));
        }
        let model = two_contacts();
        for address in [SOURCE, TARGET] {
            let rotations = first(progress);
            let index = Admission::new(&model, &rotations);
            let found = index.admitted(at(address), |id| id != cid(1));
            let expected: &[u64] = if address == SOURCE { &[2] } else { &[] };
            assert_eq!(found.into_iter().collect::<Vec<_>>(), keys(expected));
        }
    }
    let mut model = departed();
    set_trust(&mut model, 1, TrustState::Blocked);
    assert_eq!(on(&model, &first(Progress::Moved), SOURCE), keys(&[2]));
    assert_eq!(on(&model, &first(Progress::Moved), TARGET), keys(&[]));
    // A removed one has no record to admit.
    step(&mut model, Command::RemoveContact { contact: cid(1) });
    assert_eq!(on(&model, &first(Progress::Moved), SOURCE), keys(&[2]));
}

#[test]
fn a_duplicated_key_is_listed_once_and_a_blocked_record_wins_on_its_address() {
    let mut model = two_contacts();
    add_accepted(&mut model, TARGET, 3, 1);
    let rotations = first(Progress::Offered);
    assert_eq!(on(&model, &rotations, TARGET), keys(&[1, 11]));
    set_trust(&mut model, 3, TrustState::Blocked);
    assert_eq!(on(&model, &rotations, TARGET), keys(&[11]));
    assert_eq!(on(&model, &rotations, SOURCE), keys(&[1, 2, 11]));
}

#[test]
fn a_contact_that_moved_twice_keeps_both_old_addresses() {
    let mut model = with_addresses(&[SOURCE, TARGET, THIRD]);
    add_accepted(&mut model, THIRD, 1, 1);
    let rotations = [
        rotation(1, SOURCE, TARGET, &[(1, Progress::Moved)]),
        rotation(2, TARGET, THIRD, &[(1, Progress::Moved)]),
    ];
    for address in [SOURCE, TARGET, THIRD] {
        assert_eq!(on(&model, &rotations, address), keys(&[1]));
    }
    set_trust(&mut model, 1, TrustState::Blocked);
    for address in [SOURCE, TARGET, THIRD] {
        assert_eq!(on(&model, &rotations, address), keys(&[]));
    }
}

#[test]
fn a_contact_that_changed_its_key_between_two_moves_is_followed() {
    let mut model = with_addresses(&[SOURCE, TARGET, THIRD]);
    add_accepted(&mut model, THIRD, 1, 1);
    add_key(&mut model, 1, 5);
    let rotations = [
        rotation(1, SOURCE, TARGET, &[(1, Progress::Moved)]),
        rotation(2, TARGET, THIRD, &[(5, Progress::Moved)]),
    ];
    assert_eq!(on(&model, &rotations, SOURCE), keys(&[1, 5]));
}

#[test]
fn a_removed_contact_is_not_admitted_through_another_contacts_move() {
    let mut model = with_addresses(&[SOURCE, TARGET, THIRD]);
    // Contact 2 moved on from the target; a record of the removed key is at its end.
    add_accepted(&mut model, THIRD, 2, 2);
    add_accepted(&mut model, THIRD, 3, 1);
    let rotations = [
        rotation(1, SOURCE, TARGET, &[(1, Progress::Moved)]),
        rotation(2, TARGET, THIRD, &[(2, Progress::Moved)]),
    ];
    assert_eq!(on(&model, &rotations, SOURCE), keys(&[]));
}

#[test]
fn every_record_at_the_end_of_a_move_must_count() {
    let mut model = with_addresses(&[SOURCE, TARGET, THIRD]);
    add_accepted(&mut model, TARGET, 1, 1);
    add_accepted(&mut model, THIRD, 2, 1);
    let rotations = [
        rotation(1, SOURCE, TARGET, &[(1, Progress::Moved)]),
        rotation(2, TARGET, THIRD, &[(1, Progress::Moved)]),
    ];
    assert_eq!(on(&model, &rotations, SOURCE), keys(&[1]));
    set_trust(&mut model, 2, TrustState::Blocked);
    assert_eq!(on(&model, &rotations, SOURCE), keys(&[]));
    assert_eq!(on(&model, &rotations, TARGET), keys(&[1]));
}

#[test]
fn an_unknown_address_admits_nobody() {
    let found = on(&two_contacts(), &first(Progress::Offered), THIRD);
    assert_eq!(found, keys(&[]));
}
