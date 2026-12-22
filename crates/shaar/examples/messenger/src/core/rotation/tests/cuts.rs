//! Cut marks: what reconciliation asks for, and whom a marked or unread journal admits.

use shaar::PeerKey;

use super::super::{Admission, Call, Progress, RotationFacts};
use super::{
    SOURCE, TARGET, add_accepted, add_key, at, cid, confirm, key, keys, redirect, rotation, settle,
    step, with_addresses,
};
use crate::core::state::{Command, MAX_CUT_MARKS, Model};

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

fn mark(held: u64) -> Command {
    Command::CutKey {
        address: at(SOURCE),
        key: key(held),
    }
}

fn lift(model: &mut Model, held: u64) {
    let command = Command::LetBack {
        address: at(SOURCE),
        key: key(held),
    };
    step(model, command);
}

fn sdk_cut(id: u8, held: u64) -> Call {
    Call::Cut {
        rotation: [id; 16],
        contact: key(held),
    }
}

fn marked(model: &Model) -> Vec<bool> {
    [1, 11, 2]
        .map(|held| model.is_cut(at(SOURCE), key(held)))
        .to_vec()
}

fn on(model: &Model, rotations: &[RotationFacts], address: u64) -> Vec<PeerKey> {
    Admission::new(model, rotations)
        .admitted(at(address), |_| true)
        .into_iter()
        .collect()
}

fn unread(model: &Model, address: u64) -> Vec<PeerKey> {
    Admission::without_view(model)
        .admitted(at(address), |_| true)
        .into_iter()
        .collect()
}

#[test]
fn a_cut_that_only_the_journal_holds_is_marked() {
    let end = Command::CancelRedirect { contact: cid(1) };
    let mut model = two_contacts();
    redirect(&mut model, 1);
    let found = settle(&mut model, &mut first(Progress::Cut));
    assert_eq!(found.commands, [mark(1), end]);
    assert!(found.calls.is_empty());
    assert_eq!(marked(&model), [true, true, false]);

    let mut model = departed();
    let found = settle(&mut model, &mut first(Progress::MovedCut));
    assert_eq!(found.commands, [mark(1)]);
    assert_eq!(marked(&model), [true, true, false]);
}

#[test]
fn a_mark_that_the_journal_lacks_is_cut_there() {
    let table = [
        (Progress::Offered, vec![sdk_cut(1, 1)]),
        (Progress::WindowClosed, vec![sdk_cut(1, 1)]),
        (Progress::Cut, vec![]),
    ];
    for (progress, calls) in table {
        let mut model = two_contacts();
        step(&mut model, mark(1));
        let found = settle(&mut model, &mut first(progress));
        assert!(found.commands.is_empty(), "{progress:?}");
        assert_eq!(found.calls, calls, "{progress:?}");
    }
    // A planned entry was never offered: it is cancelled.
    let mut model = two_contacts();
    step(&mut model, mark(1));
    redirect(&mut model, 1);
    let mut rotations = first(Progress::Planned);
    let found = settle(&mut model, &mut rotations);
    // The rotation is kept: the contact may still be let back.
    let calls = [Call::Cancel {
        rotation: [1; 16],
        contacts: vec![key(1)],
    }];
    assert_eq!(
        found.commands,
        [Command::CancelRedirect { contact: cid(1) }]
    );
    assert_eq!(found.calls, calls);
    // An accepted move is made, and the old address is cut.
    let mut model = two_contacts();
    step(&mut model, mark(1));
    let mut rotations = first(Progress::Moved);
    let found = settle(&mut model, &mut rotations);
    assert_eq!(found.commands.len(), 2);
    assert_eq!(found.calls, [sdk_cut(1, 1)]);
    assert_eq!(rotations, first(Progress::MovedCut));
    // A removed contact with an open offer.
    let mut model = with_addresses(&[SOURCE, TARGET]);
    step(&mut model, mark(1));
    let found = settle(&mut model, &mut first(Progress::Offered));
    assert_eq!(found.calls, [sdk_cut(1, 1)]);
}

#[test]
fn a_cut_of_one_key_is_a_cut_of_the_record_in_the_same_run() {
    let mut model = two_contacts();
    let mut rotations = vec![
        rotation(1, SOURCE, TARGET, &[(1, Progress::Cut)]),
        rotation(2, SOURCE, TARGET, &[(11, Progress::Offered)]),
    ];
    let found = settle(&mut model, &mut rotations);
    assert_eq!(found.commands, [mark(1)]);
    assert_eq!(found.calls, [sdk_cut(2, 11)]);
}

#[test]
fn a_contact_let_back_is_not_marked_again() {
    for progress in [Progress::Cut, Progress::MovedCut] {
        let mut model = match progress {
            Progress::Cut => two_contacts(),
            _ => departed(),
        };
        lift(&mut model, 1);
        let found = settle(&mut model, &mut first(progress));
        assert!(found.commands.is_empty(), "{progress:?}");
        // A lifted cut alone is not worth remembering; a move is.
        let calls = match progress {
            Progress::Cut => vec![Call::Forget { rotation: [1; 16] }],
            _ => vec![],
        };
        assert_eq!(found.calls, calls, "{progress:?}");
        assert_eq!(on(&model, &first(progress), SOURCE), keys(&[1, 2, 11]));
    }
}

#[test]
fn a_let_back_beside_a_moved_contact_is_lifted_once_saved() {
    let mut model = two_contacts();
    redirect(&mut model, 2);
    confirm(&mut model, 2, TARGET);
    step(&mut model, mark(1));
    lift(&mut model, 1);
    let entries = [(1, Progress::Cut), (2, Progress::Moved)];
    let mut rotations = vec![rotation(1, SOURCE, TARGET, &entries)];
    let found = settle(&mut model, &mut rotations);
    assert!(found.commands.is_empty());
    let lifted = Call::Lift {
        rotation: [1; 16],
        contact: key(1),
    };
    assert_eq!(found.calls, [lifted]);
    let entries = [(1, Progress::Cancelled), (2, Progress::Moved)];
    assert_eq!(rotations, [rotation(1, SOURCE, TARGET, &entries)]);
}

#[test]
fn a_lifted_rotation_is_dropped_once_its_other_offer_ran_out() {
    let mut model = two_contacts();
    step(&mut model, mark(1));
    lift(&mut model, 1);
    let entries = [(1, Progress::Cancelled), (2, Progress::WindowClosed)];
    let mut rotations = vec![rotation(1, SOURCE, TARGET, &entries)];
    let found = settle(&mut model, &mut rotations);
    assert_eq!(found.calls, [Call::Forget { rotation: [1; 16] }]);
}

#[test]
fn a_cut_without_room_for_its_mark_is_shown() {
    let mut model = two_contacts();
    for index in 1..MAX_CUT_MARKS as u64 {
        step(&mut model, mark(1000 + index));
    }
    // One place is left and the record has two keys.
    let mut rotations = first(Progress::Cut);
    let found = settle(&mut model, &mut rotations);
    assert!(found.is_empty());
    assert_eq!(found.unmarked, [(at(SOURCE), key(1))]);
    // The view shuts them while it is read.
    assert_eq!(on(&model, &rotations, SOURCE), keys(&[2]));
}

#[test]
fn a_marked_contact_is_admitted_by_no_rule_on_that_address() {
    let mut model = two_contacts();
    step(&mut model, mark(11));
    assert_eq!(unread(&model, SOURCE), keys(&[2]));
    for progress in [Progress::Planned, Progress::Offered] {
        assert_eq!(on(&model, &first(progress), SOURCE), keys(&[2]));
        // It was not cut from the target.
        assert_eq!(on(&model, &first(progress), TARGET), keys(&[1, 11]));
    }
    // Moved, and the journal does not record the cut.
    let mut model = departed();
    step(&mut model, mark(1));
    assert_eq!(on(&model, &first(Progress::Moved), SOURCE), keys(&[2]));
    assert_eq!(on(&model, &first(Progress::Moved), TARGET), keys(&[1, 11]));
    // Removed and added again with a key of before: still cut.
    step(&mut model, Command::RemoveContact { contact: cid(1) });
    add_accepted(&mut model, SOURCE, 3, 11);
    assert_eq!(unread(&model, SOURCE), keys(&[2]));
}

#[test]
fn without_a_view_each_address_admits_its_own_records() {
    // Redirected: it stays on the source; the target knows nothing of it.
    let mut model = two_contacts();
    redirect(&mut model, 1);
    assert_eq!(unread(&model, SOURCE), keys(&[1, 2, 11]));
    assert_eq!(unread(&model, TARGET), keys(&[]));
    // Moved: the target admits it, the old address does not.
    let model = departed();
    assert_eq!(unread(&model, SOURCE), keys(&[2]));
    assert_eq!(unread(&model, TARGET), keys(&[1, 11]));
}
