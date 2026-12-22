//! The transition table, the refusals, the window edges, repeats and queries.

use super::super::{Served, Status};
use super::JournalError as E;
use super::MemberState::{Cancelled, Cut, Moved, MovedCut, Offered, Planned};
use super::*;
use crate::network::{RotationOffer, RotationPhase};

const MONTH: u64 = 30 * 24 * 60 * 60;

/// The rotation of one contact, driven to `state` inside its window.
fn in_state(state: MemberState) -> Journal {
    let chosen = [contact(0)];
    match state {
        Planned => planned(&chosen),
        Offered => offered(&chosen),
        Moved => offered(&chosen)
            .accept(source(), contact(0), ID, target(0), NOW)
            .expect("accept"),
        Cancelled => planned(&chosen).cancel(ID, &chosen).expect("cancel").0,
        Cut => offered(&chosen).cut(ID, contact(0)).expect("cut"),
        MovedCut => in_state(Moved).cut(ID, contact(0)).expect("cut"),
    }
}

type Event = fn(&Journal) -> Result<Journal, JournalError>;

#[test]
fn every_state_meets_every_event_as_the_table_says() {
    // `Ok(None)` means the rotation is forgotten.
    type Cell = Result<Option<MemberState>, JournalError>;
    let events: [Event; 8] = [
        |j| j.accept(source(), contact(0), ID, target(0), END - 1),
        |j| j.accept(source(), contact(0), ID, target(0), END),
        |j| j.cancel(ID, &[contact(0)]).map(|(next, _)| next),
        |j| j.cut(ID, contact(0)),
        |j| j.offer_all(ID, &[Some(target(0))], NOW),
        |j| j.forget(ID, END - 1),
        |j| j.forget(ID, END),
        |j| j.lift_cut(ID, contact(0)),
    ];
    let table: [(MemberState, [Cell; 8]); 6] = [
        (
            Planned,
            [
                Err(E::NotOffered),
                Err(E::NotOffered),
                Ok(Some(Cancelled)),
                Err(E::NotOffered),
                Ok(Some(Offered)),
                Err(E::Unfinished),
                Err(E::Unfinished),
                Ok(Some(Planned)),
            ],
        ),
        (
            Offered,
            [
                Ok(Some(Moved)),
                Err(E::WindowClosed),
                Ok(Some(Cancelled)),
                Ok(Some(Cut)),
                Ok(Some(Offered)),
                Err(E::Unfinished),
                Ok(None),
                Ok(Some(Offered)),
            ],
        ),
        (
            Moved,
            [
                Ok(Some(Moved)),
                Ok(Some(Moved)),
                Ok(Some(Moved)),
                Ok(Some(MovedCut)),
                Ok(Some(Moved)),
                Ok(None),
                Ok(None),
                Ok(Some(Moved)),
            ],
        ),
        (
            Cancelled,
            [
                Err(E::Cancelled),
                Err(E::Cancelled),
                Ok(Some(Cancelled)),
                Err(E::Cancelled),
                Ok(Some(Cancelled)),
                Ok(None),
                Ok(None),
                Ok(Some(Cancelled)),
            ],
        ),
        (
            Cut,
            [
                Err(E::Cut),
                Err(E::Cut),
                Ok(Some(Cut)),
                Ok(Some(Cut)),
                Ok(Some(Cut)),
                Ok(None),
                Ok(None),
                Ok(Some(Cancelled)),
            ],
        ),
        (
            MovedCut,
            [
                Err(E::Cut),
                Err(E::Cut),
                Ok(Some(MovedCut)),
                Ok(Some(MovedCut)),
                Ok(Some(MovedCut)),
                Ok(None),
                Ok(None),
                Err(E::ContactNotActive(0)),
            ],
        ),
    ];
    for (state, row) in table {
        for (column, (event, expected)) in events.iter().zip(row).enumerate() {
            let before = in_state(state);
            let after = event(&before);
            if let Ok(next) = &after {
                round_trip(next);
            }
            let after = after.map(|next| state_of(&next, ID, contact(0)));
            assert_eq!(after, expected, "{state:?}, event {column}");
            assert_eq!(before, in_state(state), "{state:?}, event {column}");
        }
    }
}

#[test]
fn lifting_a_cut_cancels_it_and_frees_the_contact() {
    let lifted = in_state(Cut).lift_cut(ID, contact(0)).expect("lifted");
    round_trip(&lifted);
    assert_eq!(state_of(&lifted, ID, contact(0)), Some(Cancelled));
    assert!(lifted.cuts(source()).is_empty());
    assert_eq!(lifted.lift_cut(ID, contact(0)).as_ref(), Ok(&lifted));
    let again = plan(source(), &[contact(0)], Grouping::OneNewKey);
    assert!(lifted.begin(&again, OTHER, END, NOW).is_ok());
}

#[test]
fn a_moved_cut_is_never_lifted() {
    let cut = in_state(MovedCut);
    assert_eq!(cut.lift_cut(ID, contact(0)), Err(E::ContactNotActive(0)));
    assert_eq!(cut.cuts(source()), [contact(0)]);
}

#[test]
fn lifting_leaves_other_entries_and_refuses_the_unknown() {
    let journal = offered(&[contact(0), contact(1)])
        .accept(source(), contact(1), ID, target(0), NOW)
        .and_then(|next| next.cut(ID, contact(0)))
        .expect("events");
    let lifted = journal.lift_cut(ID, contact(0)).expect("lifted");
    assert_eq!(state_of(&lifted, ID, contact(1)), Some(Moved));
    assert_eq!(lifted.restore(source()), journal.restore(source()));
    assert_eq!(journal.lift_cut(OTHER, contact(0)), Err(E::UnknownRotation));
    assert_eq!(journal.lift_cut(ID, contact(2)), Err(E::UnknownContact(0)));
}

#[test]
fn choosing_a_contact_again_depends_on_its_state_and_window() {
    let cases = [
        (Planned, END - 1, Err(E::ContactBusy(0))),
        (Planned, END, Err(E::ContactBusy(0))),
        (Offered, END - 1, Err(E::ContactBusy(0))),
        (Offered, END, Ok(Cancelled)),
        (Offered, END + 1, Ok(Cancelled)),
        (Moved, END - 1, Err(E::ContactNotActive(0))),
        (Moved, END, Err(E::ContactNotActive(0))),
        (Cancelled, END - 1, Ok(Cancelled)),
        (Cancelled, END, Ok(Cancelled)),
        (Cut, END - 1, Err(E::ContactNotActive(0))),
        (Cut, END, Err(E::ContactNotActive(0))),
        (MovedCut, END - 1, Err(E::ContactNotActive(0))),
        (MovedCut, END, Err(E::ContactNotActive(0))),
    ];
    let again = plan(source(), &[contact(0)], Grouping::OneNewKey);
    for (state, now, expected) in cases {
        let before = in_state(state);
        let after = before.begin(&again, OTHER, now + 100, now);
        if let Ok(next) = &after {
            assert_eq!(state_of(next, OTHER, contact(0)), Some(Planned));
            round_trip(next);
        }
        let old = after.map(|next| state_of(&next, ID, contact(0)).expect("old entry"));
        assert_eq!(old, expected, "{state:?} at {now}");
        assert_eq!(before, in_state(state));
    }
}

#[test]
fn another_source_is_free_to_choose_the_same_contact() {
    let other = plan(key(2), &[contact(0)], Grouping::OneNewKey);
    for state in [Planned, Offered, Moved, Cut, MovedCut] {
        let next = in_state(state)
            .begin(&other, OTHER, END, NOW)
            .expect("begin");
        round_trip(&next);
    }
}

#[test]
fn begin_refuses_the_id_and_the_window() {
    let one = plan(source(), &[contact(0)], Grouping::OneNewKey);
    let empty = Journal::default();
    assert_eq!(empty.begin(&one, [0; 16], END, NOW), Err(E::ZeroId));
    assert_eq!(empty.begin(&one, ID, NOW - 1, NOW), Err(E::Window));
    assert_eq!(empty.begin(&one, ID, NOW, NOW), Err(E::Window));
    assert_eq!(empty.begin(&one, ID, NOW + MONTH + 1, NOW), Err(E::Window));
    assert!(empty.begin(&one, ID, NOW + 1, NOW).is_ok());
    assert!(empty.begin(&one, ID, NOW + MONTH, NOW).is_ok());

    let held = planned(&[contact(0), contact(1)]);
    let same = [contact(0), contact(1)];
    for (request, not_after) in [
        (plan(key(2), &same, Grouping::OneNewKey), END),
        (plan(source(), &same, Grouping::OneNewKey), END + 1),
        (plan(source(), &same, Grouping::PerContact), END),
        (
            plan(source(), &[contact(0), contact(2)], Grouping::OneNewKey),
            END,
        ),
        (one, END),
    ] {
        assert_eq!(held.begin(&request, ID, not_after, NOW), Err(E::IdInUse));
    }
}

#[test]
fn begin_names_the_position_of_the_busy_or_inactive_contact() {
    let held = planned(&[contact(0)]);
    let pair = plan(source(), &[contact(1), contact(0)], Grouping::PerContact);
    assert_eq!(held.begin(&pair, OTHER, END, NOW), Err(E::ContactBusy(1)));
    let moved = in_state(Moved);
    assert_eq!(
        moved.begin(&pair, OTHER, END, NOW),
        Err(E::ContactNotActive(1))
    );
}

#[test]
fn a_refused_choice_cancels_no_lapsed_entry() {
    let lapsed = offered(&[contact(0)]);
    let busy = plan(source(), &[contact(1)], Grouping::OneNewKey);
    let held = lapsed.begin(&busy, OTHER, END + 100, NOW).expect("begin");
    let both = plan(source(), &[contact(0), contact(1)], Grouping::OneNewKey);
    assert_eq!(
        held.begin(&both, [9; 16], END + 100, END),
        Err(E::ContactBusy(1))
    );
    assert_eq!(state_of(&held, ID, contact(0)), Some(Offered));
}

#[test]
fn the_window_closes_at_not_after() {
    let open = offered(&[contact(0)]);
    for (now, is_open) in [(END - 1, true), (END, false), (END + 1, false)] {
        let accepted = open.accept(source(), contact(0), ID, target(0), now);
        assert_eq!(accepted.is_ok(), is_open);
        assert_eq!(accepted.err(), (!is_open).then_some(E::WindowClosed));
        let status = if is_open {
            Status::Offered
        } else {
            Status::WindowClosed
        };
        let statuses: Vec<_> = open.statuses(ID, now).collect();
        assert_eq!(statuses, [(0, contact(0), status)]);
        assert_eq!(open.offers(source(), now).len(), usize::from(is_open));
        assert_eq!(open.served(now).len(), usize::from(is_open));
        assert_eq!(open.is_finished(ID, now), Some(!is_open));
        assert_eq!(open.restore(source()).len(), 1);
    }
}

#[test]
fn repeated_events_change_nothing() {
    let begun = plan(source(), &[contact(0), contact(1)], Grouping::OneNewKey);
    let journal = planned(&[contact(0), contact(1)]);
    assert_eq!(journal.begin(&begun, ID, END, NOW).as_ref(), Ok(&journal));
    // A journal replay is harmless after the window too.
    assert_eq!(
        journal.begin(&begun, ID, END, END + 1).as_ref(),
        Ok(&journal)
    );

    let journal = offered(&[contact(0), contact(1)]);
    let targets = [Some(target(0))];
    assert_eq!(journal.offer_all(ID, &targets, END).as_ref(), Ok(&journal));
    assert_eq!(journal.begin(&begun, ID, END, NOW).as_ref(), Ok(&journal));

    let moved = journal
        .accept(source(), contact(0), ID, target(0), NOW)
        .expect("accept");
    for now in [NOW, END, END + MONTH] {
        let again = moved.accept(source(), contact(0), ID, target(0), now);
        assert_eq!(again.as_ref(), Ok(&moved));
    }

    let (cancelled, kept) = moved.cancel(ID, &[contact(1)]).expect("cancel");
    assert_eq!(kept, Vec::<usize>::new());
    let (again, _) = cancelled.cancel(ID, &[contact(1)]).expect("cancel again");
    assert_eq!(again, cancelled);

    let cut = cancelled.cut(ID, contact(0)).expect("cut");
    assert_eq!(cut.cut(ID, contact(0)).as_ref(), Ok(&cut));

    let gone = cut.forget(ID, NOW).expect("forget");
    assert_eq!(gone, Journal::default());
    assert_eq!(gone.forget(ID, NOW), Ok(Journal::default()));
}

#[test]
fn accept_refuses_what_it_does_not_know() {
    let open = offered(&[contact(0)]);
    let accept = |source, contact, id, target| open.accept(source, contact, id, target, NOW);
    assert_eq!(
        accept(source(), contact(0), OTHER, target(0)),
        Err(E::UnknownRotation)
    );
    assert_eq!(
        accept(key(2), contact(0), ID, target(0)),
        Err(E::WrongSource)
    );
    assert_eq!(
        accept(source(), contact(1), ID, target(0)),
        Err(E::UnknownContact(0))
    );
    assert_eq!(accept(source(), contact(0), ID, target(1)), Err(E::Stale));
    let moved = in_state(Moved);
    assert_eq!(
        moved.accept(source(), contact(0), ID, target(1), NOW),
        Err(E::Stale)
    );
}

#[test]
fn events_on_unknown_rotations_and_contacts_are_refused() {
    let open = offered(&[contact(0)]);
    assert_eq!(open.offer_all(OTHER, &[], NOW), Err(E::UnknownRotation));
    assert_eq!(open.cancel(OTHER, &[]), Err(E::UnknownRotation));
    assert_eq!(open.cut(OTHER, contact(0)), Err(E::UnknownRotation));
    assert_eq!(open.cut(ID, contact(1)), Err(E::UnknownContact(0)));
    assert_eq!(
        open.cancel(ID, &[contact(0), contact(1)]),
        Err(E::UnknownContact(1))
    );
    assert_eq!(state_of(&open, ID, contact(0)), Some(Offered));
    assert_eq!(open.is_finished(OTHER, NOW), None);
    assert_eq!(open.statuses(OTHER, NOW).count(), 0);
}

#[test]
fn cancel_reports_the_contacts_that_stay() {
    let chosen = [contact(0), contact(1), contact(2)];
    let journal = offered(&chosen)
        .accept(source(), contact(0), ID, target(0), NOW)
        .expect("accept")
        .cut(ID, contact(1))
        .expect("cut");
    let (next, kept) = journal.cancel(ID, &chosen).expect("cancel");
    assert_eq!(kept, [0, 1]);
    assert_eq!(state_of(&next, ID, contact(0)), Some(Moved));
    assert_eq!(state_of(&next, ID, contact(1)), Some(Cut));
    assert_eq!(state_of(&next, ID, contact(2)), Some(Cancelled));
    round_trip(&next);
    let (same, kept) = journal.cancel(ID, &[]).expect("empty cancel");
    assert_eq!((same, kept), (journal, Vec::new()));
}

#[test]
fn offering_needs_a_distinct_foreign_target_per_live_group() {
    let chosen = [contact(0), contact(1), contact(2)];
    let journal = Journal::default()
        .begin(&plan(source(), &chosen, Grouping::PerContact), ID, END, NOW)
        .expect("begin");
    let [t0, t1, t2] = [0, 1, 2].map(|index| Some(target(index)));
    for (targets, refusal) in [
        (vec![t0, t1], E::GroupCount),
        (vec![t0, t1, t2, None], E::GroupCount),
        (vec![t0, t1, None], E::MissingTarget),
        (vec![t0, t1, Some(source())], E::TargetIsSource),
        (vec![t0, t1, t0], E::RepeatedTarget),
        (vec![t0, t1, Some(contact(0))], E::TargetIsContact),
    ] {
        assert_eq!(journal.offer_all(ID, &targets, NOW), Err(refusal));
    }
    // The targets may have taken long: nothing is offered from the window end on.
    for now in [END, END + 1] {
        assert_eq!(journal.offer_all(ID, &[t0, t1, t2], now), Err(E::Window));
    }
    assert!(journal.offer_all(ID, &[t0, t1, t2], END - 1).is_ok());
    let next = journal.offer_all(ID, &[t0, t1, t2], NOW).expect("offer");
    round_trip(&next);
    assert_eq!(
        next.offer_all(ID, &[t0, t2, t1], NOW),
        Err(E::AlreadyOffered)
    );
    assert_eq!(
        next.offer_all(ID, &[t0, t1, None], NOW),
        Err(E::AlreadyOffered)
    );
    // A group cancelled after the offer may be replayed without its key.
    let (cancelled, _) = next.cancel(ID, &[contact(2)]).expect("cancel");
    assert_eq!(
        cancelled.offer_all(ID, &[t0, t1, None], NOW).as_ref(),
        Ok(&cancelled)
    );
}

#[test]
fn a_cancelled_group_takes_no_target() {
    let chosen = [contact(0), contact(1)];
    let journal = Journal::default()
        .begin(&plan(source(), &chosen, Grouping::PerContact), ID, END, NOW)
        .expect("begin");
    let (journal, _) = journal.cancel(ID, &[contact(1)]).expect("cancel");
    let without = journal
        .offer_all(ID, &[Some(target(0)), None], NOW)
        .expect("offer");
    // Even a key that would be refused for a live group is not recorded.
    let with = journal
        .offer_all(ID, &[Some(target(0)), Some(source())], NOW)
        .expect("offer");
    assert_eq!(with, without);
    assert_eq!(without.served(NOW).len(), 1);
    assert_eq!(
        without.offer_all(ID, &[Some(target(0)), Some(target(1))], NOW),
        Ok(without.clone())
    );
    round_trip(&without);
}

#[test]
fn queries_give_the_restore_offer_and_serve_views() {
    let grouping = Grouping::Partition(vec![vec![contact(0)], vec![contact(1)]]);
    let chosen = [contact(0), contact(1)];
    let journal = Journal::default()
        .begin(&plan(source(), &chosen, grouping), ID, END, NOW)
        .expect("begin");
    assert!(journal.restore(source()).is_empty());
    assert!(journal.served(NOW).is_empty());
    let journal = journal
        .offer_all(ID, &[Some(target(0)), Some(target(1))], NOW)
        .expect("offer")
        .accept(source(), contact(0), ID, target(0), NOW)
        .expect("accept");
    let offer = |index| RotationOffer {
        rotation_id: ID,
        target: target(index),
        window_end: END,
    };
    assert_eq!(
        journal.restore(source()),
        [
            (contact(0), offer(0), RotationPhase::Moved),
            (contact(1), offer(1), RotationPhase::Offered),
        ]
    );
    assert!(journal.restore(key(2)).is_empty());
    assert_eq!(journal.offers(source(), NOW), [(contact(1), offer(1))]);
    let served = |group: usize, index| Served {
        rotation_id: ID,
        group,
        target: target(index),
    };
    assert_eq!(journal.served(NOW), [served(0, 0), served(1, 1)]);
    // A contact cut while only offered keeps no target.
    let dropped = journal.cut(ID, contact(1)).expect("cut");
    assert_eq!(dropped.served(NOW), [served(0, 0)]);
    // A lapsed offer needs no server; a moved contact does, also after a cut.
    assert_eq!(journal.served(END), [served(0, 0)]);
    let cut = journal.cut(ID, contact(0)).expect("cut");
    let after = cut.served(END);
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].rotation_id, ID);
    assert_eq!(after[0].group, 0);
    assert_eq!(after[0].target, target(0));
    assert_eq!(cut.restore(source()).len(), 1);
    let statuses: Vec<_> = cut.statuses(ID, END).collect();
    assert_eq!(
        statuses,
        [
            (0, contact(0), Status::MovedCut),
            (1, contact(1), Status::WindowClosed),
        ]
    );
}

#[test]
fn cuts_are_the_hard_cut_contacts_of_one_source_until_forgotten() {
    let chosen = [contact(0), contact(1), contact(2)];
    let journal = offered(&chosen)
        .accept(source(), contact(1), ID, target(0), NOW)
        .expect("accept");
    assert!(journal.cuts(source()).is_empty());
    let other = plan(key(2), &chosen[..1], Grouping::OneNewKey);
    let journal = journal
        .begin(&other, OTHER, END, NOW)
        .and_then(|next| next.offer_all(OTHER, &[Some(target(1))], NOW))
        .and_then(|next| next.cut(OTHER, contact(0)))
        .and_then(|next| next.cut(ID, contact(1)))
        .and_then(|next| next.cancel(ID, &[contact(2)]).map(|(next, _)| next))
        .expect("events");
    assert_eq!(journal.cuts(source()), [contact(1)]);
    assert_eq!(journal.cuts(key(2)), [contact(0)]);
    assert!(journal.cuts(key(3)).is_empty());
    assert!(journal.restore(key(2)).is_empty());
    let journal = journal.cut(ID, contact(0)).expect("cut");
    let mut cut = journal.cuts(source());
    cut.sort();
    let mut expected = [contact(0), contact(1)];
    expected.sort();
    assert_eq!(cut, expected);
    let journal = journal.forget(ID, NOW).expect("forget");
    assert!(journal.cuts(source()).is_empty());
}
