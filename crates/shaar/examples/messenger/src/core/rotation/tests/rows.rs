//! Each row of reconciliation, then what lies outside the rows. `settle` also checks that a
//! second run gives nothing.

use shaar::{ContactState, Grouping, RotationBounds, RotationRequest, RotationTarget};

use super::super::{Call, MoveRefusal, Progress, Refused, Steps, reconcile};
use super::{
    SOURCE, TARGET, THIRD, add_accepted, add_key, add_pending, at, cid, key, keys, own, redirect,
    rotation, run, set_current, set_trust, settle, step, with_addresses,
};
use crate::core::contacts::{ContactPhase, TrustState};
use crate::core::state::{Command, Model, ModelError};

/// A source and a target; contact 1 on the source holds key 1.
fn one_contact() -> Model {
    let mut model = with_addresses(&[SOURCE, TARGET]);
    add_accepted(&mut model, SOURCE, 1, 1);
    model
}

fn begin() -> Command {
    Command::BeginRedirect { contact: cid(1) }
}

fn end() -> Command {
    Command::CancelRedirect { contact: cid(1) }
}

fn mark(held: u64) -> Command {
    Command::CutKey {
        address: at(SOURCE),
        key: key(held),
    }
}

fn moved() -> Command {
    Command::ConfirmRotation {
        contact: cid(1),
        target: at(TARGET),
    }
}

fn cancel(id: u8, held: &[u64]) -> Call {
    Call::Cancel {
        rotation: [id; 16],
        contacts: keys(held),
    }
}

fn forget(id: u8) -> Call {
    Call::Forget { rotation: [id; 16] }
}

fn reoffer(replaced: u64) -> Call {
    Call::Reoffer {
        contact: cid(1),
        target: own(TARGET),
        replaces: vec![([1; 16], key(replaced))],
    }
}

fn steps(commands: Vec<Command>, calls: Vec<Call>) -> Steps {
    Steps {
        commands,
        calls,
        ..Steps::default()
    }
}

fn refused(contact: u64, target: u64, reason: MoveRefusal) -> Vec<Refused> {
    vec![Refused {
        contact: cid(contact),
        target: at(target),
        reason,
    }]
}

#[test]
fn each_progress_state_gives_its_row() {
    let open = (vec![begin()], vec![]);
    let moving = (vec![begin(), moved()], vec![moved()]);
    let back = (vec![], vec![end()]);
    let table = [
        (Progress::Planned, &open, OFFERING),
        (Progress::Offered, &open, OFFERING),
        (Progress::Moved, &moving, MOVED),
        (Progress::MovedCut, &moving, MOVED),
        (Progress::WindowClosed, &back, STAYS),
        (Progress::Cancelled, &back, STAYS),
        (Progress::Cut, &back, STAYS),
    ];
    for (progress, (from_active, from_redirecting), (address, phase)) in table {
        for (redirected, expected) in [(false, from_active), (true, from_redirecting)] {
            let mut model = one_contact();
            if redirected {
                redirect(&mut model, 1);
            }
            let mut rotations = vec![rotation(1, SOURCE, TARGET, &[(1, progress)])];
            let found = settle(&mut model, &mut rotations);
            let calls = match progress {
                Progress::Cancelled => vec![forget(1)],
                _ => vec![],
            };
            // A cut that the model does not know yet is marked first.
            let mut commands = match progress {
                Progress::Cut | Progress::MovedCut => vec![mark(1)],
                _ => vec![],
            };
            commands.extend(expected.clone());
            assert_eq!(found, steps(commands, calls), "{progress:?}");
            let record = model.contact(cid(1)).unwrap();
            assert_eq!(record.address(), at(address), "{progress:?}");
            assert_eq!(record.phase(), phase, "{progress:?}");
        }
    }
}

const OFFERING: (u64, ContactPhase) = (SOURCE, ContactPhase::Redirecting);
const MOVED: (u64, ContactPhase) = (TARGET, ContactPhase::Active);
const STAYS: (u64, ContactPhase) = (SOURCE, ContactPhase::Active);

#[test]
fn a_rotation_whose_cut_was_lifted_is_dropped_unless_something_else_is_kept() {
    let cases = [
        (Progress::Cancelled, true),
        (Progress::WindowClosed, true),
        (Progress::Cut, false),
        (Progress::Moved, false),
        (Progress::MovedCut, false),
    ];
    for (other, dropped) in cases {
        let mut model = one_contact();
        add_accepted(&mut model, SOURCE, 2, 2);
        let address = at(SOURCE);
        step(&mut model, mark(1));
        step(
            &mut model,
            Command::LetBack {
                address,
                key: key(1),
            },
        );
        let entries = [(1, Progress::Cut), (2, other)];
        let mut rotations = vec![rotation(1, SOURCE, TARGET, &entries)];
        let found = run(&mut model, &mut rotations);
        assert_eq!(found.calls.contains(&forget(1)), dropped, "{other:?}");
    }
    // While the mark stands the rotation is what lets the user lift it.
    let mut model = one_contact();
    let mut rotations = vec![rotation(1, SOURCE, TARGET, &[(1, Progress::Cut)])];
    assert!(!run(&mut model, &mut rotations).calls.contains(&forget(1)));
}

#[test]
fn a_blocked_removed_or_unaccepted_contact_is_cancelled() {
    for progress in [Progress::Planned, Progress::Offered] {
        let mut blocked = one_contact();
        set_trust(&mut blocked, 1, TrustState::Blocked);
        let removed = with_addresses(&[SOURCE, TARGET]);
        // Removed and added again by the user.
        let mut added = with_addresses(&[SOURCE, TARGET]);
        add_pending(&mut added, SOURCE, 1, 1);
        for mut model in [blocked, removed, added] {
            let mut rotations = vec![rotation(1, SOURCE, TARGET, &[(1, progress)])];
            let found = settle(&mut model, &mut rotations);
            assert_eq!(found, steps(vec![], vec![cancel(1, &[1]), forget(1)]));
        }
    }
}

#[test]
fn a_move_of_a_blocked_or_removed_contact_is_cut_and_not_made() {
    let mut blocked = one_contact();
    set_trust(&mut blocked, 1, TrustState::Blocked);
    let removed = with_addresses(&[SOURCE, TARGET]);
    for mut model in [blocked, removed] {
        let mut rotations = vec![rotation(1, SOURCE, TARGET, &[(1, Progress::Moved)])];
        let found = settle(&mut model, &mut rotations);
        let cut = Call::Cut {
            rotation: [1; 16],
            contact: key(1),
        };
        assert_eq!(found, steps(vec![mark(1)], vec![cut]));
    }
    // Another contact of an address holds the same key and is not asked: the move is one of
    // the blocked record.
    let mut model = with_addresses(&[SOURCE, TARGET, THIRD]);
    add_accepted(&mut model, SOURCE, 1, 1);
    set_trust(&mut model, 1, TrustState::Blocked);
    add_accepted(&mut model, THIRD, 2, 1);
    let mut rotations = vec![rotation(1, SOURCE, TARGET, &[(1, Progress::Moved)])];
    let found = settle(&mut model, &mut rotations);
    assert_eq!(found.commands, [mark(1)]);
    assert_eq!(model.contact(cid(2)).unwrap().address(), at(THIRD));
    // What the user let back stays so.
    let mut model = one_contact();
    set_trust(&mut model, 1, TrustState::Blocked);
    let address = at(SOURCE);
    step(
        &mut model,
        Command::LetBack {
            address,
            key: key(1),
        },
    );
    let mut rotations = vec![rotation(1, SOURCE, TARGET, &[(1, Progress::Moved)])];
    assert_eq!(settle(&mut model, &mut rotations), Steps::default());
}

#[test]
fn a_redirect_that_no_rotation_names_ends() {
    let mut model = one_contact();
    redirect(&mut model, 1);
    let found = settle(&mut model, &mut Vec::new());
    assert_eq!(found, steps(vec![end()], vec![]));
}

#[test]
fn an_older_entry_does_not_undo_a_newer_one() {
    for older in [Progress::Cancelled, Progress::WindowClosed] {
        let mut model = one_contact();
        add_key(&mut model, 1, 2);
        set_current(&mut model, 1, 2);
        let mut rotations = vec![
            rotation(1, SOURCE, TARGET, &[(1, older)]),
            rotation(2, SOURCE, TARGET, &[(2, Progress::Offered)]),
            rotation(3, SOURCE, TARGET, &[(1, older)]),
        ];
        let found = settle(&mut model, &mut rotations);
        let calls = match older {
            Progress::Cancelled => vec![forget(1), forget(3)],
            _ => vec![],
        };
        assert_eq!(found, steps(vec![begin()], calls), "{older:?}");
    }
}

#[test]
fn a_planned_entry_of_a_closed_window_is_cancelled() {
    for (redirected, commands) in [(true, vec![end()]), (false, vec![])] {
        let mut model = one_contact();
        if redirected {
            redirect(&mut model, 1);
        }
        let mut rotations = vec![rotation(1, SOURCE, TARGET, &[(1, Progress::Planned)])];
        rotations[0].lapsed = true;
        let found = settle(&mut model, &mut rotations);
        assert_eq!(found, steps(commands, vec![cancel(1, &[1]), forget(1)]));
    }
    // The SDK itself says when an offer's window closed.
    let mut model = one_contact();
    let mut rotations = vec![rotation(1, SOURCE, TARGET, &[(1, Progress::Offered)])];
    rotations[0].lapsed = true;
    let found = settle(&mut model, &mut rotations);
    assert_eq!(found, steps(vec![begin()], vec![]));
}

#[test]
fn a_start_in_progress_is_left_alone() {
    let mut model = with_addresses(&[SOURCE]);
    add_accepted(&mut model, SOURCE, 1, 1);
    let rotations = [rotation(1, SOURCE, TARGET, &[(1, Progress::Planned)])];
    let found = reconcile(&model, &rotations, &[own(TARGET)]);
    assert_eq!(found, Steps::default());
    // The same record without the start is an orphan.
    let found = reconcile(&model, &rotations, &[own(THIRD)]);
    assert_eq!(found, steps(vec![], vec![cancel(1, &[1]), forget(1)]));
}

#[test]
fn a_rotation_that_lost_its_target_before_any_move_is_dropped() {
    for progress in [Progress::Planned, Progress::Offered, Progress::Cancelled] {
        let mut model = with_addresses(&[SOURCE]);
        add_accepted(&mut model, SOURCE, 1, 1);
        redirect(&mut model, 1);
        let mut rotations = vec![rotation(1, SOURCE, TARGET, &[(1, progress)])];
        let found = settle(&mut model, &mut rotations);
        let calls = match progress {
            Progress::Cancelled => vec![forget(1)],
            _ => vec![cancel(1, &[1]), forget(1)],
        };
        assert_eq!(found, steps(vec![end()], calls), "{progress:?}");
        assert!(rotations.is_empty());
    }
}

#[test]
fn a_rotation_with_a_move_or_an_open_entry_is_kept() {
    // The target is gone, but the move is worth remembering.
    let mut model = with_addresses(&[SOURCE]);
    add_accepted(&mut model, SOURCE, 1, 1);
    redirect(&mut model, 1);
    let mut rotations = vec![rotation(1, SOURCE, TARGET, &[(1, Progress::Moved)])];
    let found = settle(&mut model, &mut rotations);
    assert_eq!(found, steps(vec![end()], vec![]));
    // One entry is cancelled now, another is still open.
    let mut model = one_contact();
    set_trust(&mut model, 1, TrustState::Blocked);
    add_accepted(&mut model, SOURCE, 2, 2);
    redirect(&mut model, 2);
    let entries = [(1, Progress::Offered), (2, Progress::Offered)];
    let mut rotations = vec![rotation(1, SOURCE, TARGET, &entries)];
    let found = settle(&mut model, &mut rotations);
    assert_eq!(found, steps(vec![], vec![cancel(1, &[1])]));
}

#[test]
fn a_removed_source_cancels_what_is_open_and_forgets() {
    let mut model = with_addresses(&[TARGET]);
    let entries = [
        (1, Progress::Offered),
        (2, Progress::Moved),
        (3, Progress::WindowClosed),
    ];
    let mut rotations = vec![rotation(1, SOURCE, TARGET, &entries)];
    let found = settle(&mut model, &mut rotations);
    assert_eq!(found, steps(vec![], vec![cancel(1, &[1]), forget(1)]));
}

#[test]
fn a_move_that_the_model_would_refuse_is_shown_and_not_made() {
    let mut taken = one_contact();
    add_accepted(&mut taken, TARGET, 9, 1);
    let mut full = one_contact();
    for index in 0..256 {
        add_pending(&mut full, TARGET, 100 + index, 100 + index);
    }
    let cases = [
        (taken, MoveRefusal::KeyTaken),
        (full, MoveRefusal::TargetFull),
    ];
    for (mut model, reason) in cases {
        redirect(&mut model, 1);
        let mut rotations = vec![rotation(1, SOURCE, TARGET, &[(1, Progress::Moved)])];
        // Shown at every run, with nothing to do.
        for _ in 0..2 {
            let found = settle(&mut model, &mut rotations);
            assert!(found.is_empty());
            assert_eq!(found.refused, refused(1, TARGET, reason));
        }
    }
}

#[test]
fn two_records_of_one_key_do_not_both_move_to_one_address() {
    let mut model = with_addresses(&[SOURCE, TARGET, THIRD]);
    add_accepted(&mut model, SOURCE, 1, 1);
    add_accepted(&mut model, TARGET, 2, 1);
    let mut rotations = vec![
        rotation(1, SOURCE, THIRD, &[(1, Progress::Moved)]),
        rotation(2, TARGET, THIRD, &[(1, Progress::Moved)]),
    ];
    let to_third = Command::ConfirmRotation {
        contact: cid(1),
        target: at(THIRD),
    };
    let found = settle(&mut model, &mut rotations);
    assert_eq!(found.commands, vec![begin(), to_third]);
    assert_eq!(found.calls, vec![]);
    assert_eq!(found.refused, refused(2, THIRD, MoveRefusal::KeyTaken));
}

/// Contact 1 took key 2 while it was offered the move of key 1.
fn changed_key(redirected: bool) -> Model {
    let mut model = one_contact();
    if redirected {
        redirect(&mut model, 1);
    }
    add_key(&mut model, 1, 2);
    set_current(&mut model, 1, 2);
    model
}

#[test]
fn a_contact_that_changed_its_key_is_offered_again() {
    for (redirected, commands) in [(true, vec![]), (false, vec![begin()])] {
        for progress in [Progress::Planned, Progress::Offered] {
            let mut model = changed_key(redirected);
            let mut rotations = vec![rotation(1, SOURCE, TARGET, &[(1, progress)])];
            let found = run(&mut model, &mut rotations);
            assert_eq!(found, steps(commands.clone(), vec![reoffer(1)]));
            // The replaced rotation gives its journal place back.
            let found = settle(&mut model, &mut rotations);
            assert_eq!(found, steps(vec![], vec![forget(1)]));
            assert_eq!(rotations.len(), 1);
        }
    }
    // An offer of the current key that ran out is made again, too.
    let mut model = changed_key(true);
    let mut rotations = vec![
        rotation(1, SOURCE, TARGET, &[(1, Progress::Offered)]),
        rotation(2, SOURCE, TARGET, &[(2, Progress::WindowClosed)]),
    ];
    let found = run(&mut model, &mut rotations);
    assert_eq!(found, steps(vec![], vec![reoffer(1)]));
    let found = settle(&mut model, &mut rotations);
    assert_eq!(found, steps(vec![], vec![forget(1)]));
    // One that was never made is cancelled and forgotten before the new one.
    let mut model = changed_key(true);
    let mut rotations = vec![
        rotation(1, SOURCE, TARGET, &[(1, Progress::Offered)]),
        rotation(2, SOURCE, TARGET, &[(2, Progress::Planned)]),
    ];
    rotations[1].lapsed = true;
    let found = run(&mut model, &mut rotations);
    let calls = vec![cancel(2, &[2]), forget(2), reoffer(1)];
    assert_eq!(found, steps(vec![], calls));
}

#[test]
fn a_stale_offer_is_cancelled_once_the_current_key_is_covered() {
    // Stopped between the new rotation and the cancel of the old one.
    for current in [Progress::Planned, Progress::Offered] {
        let mut model = changed_key(true);
        let mut rotations = vec![
            rotation(1, SOURCE, TARGET, &[(1, Progress::Offered)]),
            rotation(2, SOURCE, TARGET, &[(2, current)]),
        ];
        let found = settle(&mut model, &mut rotations);
        let calls = vec![cancel(1, &[1]), forget(1)];
        assert_eq!(found, steps(vec![], calls), "{current:?}");
    }
    // The program removed the current key from the old address: the whole record is cut.
    let mut model = changed_key(true);
    let mut rotations = vec![
        rotation(1, SOURCE, TARGET, &[(1, Progress::Offered)]),
        rotation(2, SOURCE, TARGET, &[(2, Progress::Cut)]),
    ];
    let found = settle(&mut model, &mut rotations);
    let cut = Call::Cut {
        rotation: [1; 16],
        contact: key(1),
    };
    assert_eq!(found, steps(vec![mark(2), end()], vec![cut]));
}

#[test]
fn a_move_accepted_while_the_new_offer_is_open_moves_and_cancels_it() {
    let mut model = changed_key(true);
    let mut rotations = vec![
        rotation(1, SOURCE, TARGET, &[(1, Progress::Moved)]),
        rotation(2, SOURCE, TARGET, &[(2, Progress::Offered)]),
    ];
    let found = settle(&mut model, &mut rotations);
    let calls = vec![cancel(2, &[2]), forget(2)];
    assert_eq!(found, steps(vec![moved()], calls));
}

#[test]
fn the_planner_takes_a_redirected_contact_that_is_offered_again() {
    let mut model = one_contact();
    add_accepted(&mut model, SOURCE, 2, 3);
    assert_eq!(
        model.reoffer_input(cid(1)),
        Err(ModelError::PhaseConflict(cid(1)))
    );
    assert_eq!(
        model.reoffer_input(cid(9)),
        Err(ModelError::UnknownContact(cid(9)))
    );
    redirect(&mut model, 1);
    redirect(&mut model, 2);
    add_key(&mut model, 1, 2);
    set_current(&mut model, 1, 2);
    let input = model.reoffer_input(cid(1)).unwrap();
    assert_eq!(input.chosen(), &[key(2)]);
    assert_eq!(input.contacts()[0].state, ContactState::Active);
    assert_eq!(input.contacts()[1].state, ContactState::Redirecting);
    let targets = [RotationTarget::Key(own(TARGET))];
    let request = RotationRequest {
        source: own(SOURCE),
        contacts: input.contacts(),
        chosen: input.chosen(),
        grouping: Grouping::OneNewKey,
        targets: &targets,
        bounds: RotationBounds::DEFAULT,
    };
    assert!(shaar::plan_rotation(&request).is_ok());
}

#[test]
fn a_snapshot_keeps_keys_changed_during_a_redirect() {
    let mut model = changed_key(true);
    let remove = Command::RemoveKey {
        contact: cid(1),
        key: key(1),
    };
    step(&mut model, remove);
    assert_eq!(model.check(), Ok(()));
    assert_eq!(Model::from_snapshot(model.snapshot()), Ok(model));
}
