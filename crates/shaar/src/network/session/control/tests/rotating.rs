//! FLEX-L4b on the network layer: the rotation rules of the live table, the one
//! read bound of an exchange and the second look at the gate and the contact
//! before an answer.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::*;
use crate::network::{
    AnswerFuture, Confirmation, Gone, KeyAccess, RotationAnswers, RotationOffer,
    RotationOfferError, RotationPhase, exchange_on,
};

const NOW: u64 = 1_800_000_000;
const THIRTY_DAYS: u64 = 30 * 24 * 60 * 60;
const SERVER: u8 = 1;
const CONTACT: u8 = 2;
const OTHER: u8 = 3;
const TARGET: u8 = 9;

fn table() -> Allowlist {
    Allowlist::live(&[key(CONTACT), key(OTHER)], 4, key(SERVER), None).expect("table builds")
}

fn offer(id: u8, target: u8, window_end: u64) -> RotationOffer {
    RotationOffer {
        rotation_id: [id; 16],
        target: key(target),
        window_end,
    }
}

fn phase(table: &Allowlist, contact: u8) -> Option<RotationPhase> {
    table.rotation_of(&key(contact)).map(|(_, phase)| phase)
}

#[test]
fn an_offer_needs_an_active_contact_a_foreign_target_an_id_and_an_open_window() {
    let table = table();
    let good = offer(1, TARGET, NOW + 1);
    assert_eq!(
        table.offer_rotation(key(7), good, NOW),
        Err(RotationOfferError::NotActive),
        "an absent contact"
    );
    table
        .set_access(key(OTHER), KeyAccess::Refused)
        .expect("the key is refused");
    assert_eq!(
        table.offer_rotation(key(OTHER), good, NOW),
        Err(RotationOfferError::NotActive),
        "a refused contact"
    );
    for target in [SERVER, CONTACT] {
        assert_eq!(
            table.offer_rotation(key(CONTACT), offer(1, target, NOW + 1), NOW),
            Err(RotationOfferError::Target)
        );
    }
    assert_eq!(
        table.offer_rotation(key(CONTACT), offer(0, TARGET, NOW + 1), NOW),
        Err(RotationOfferError::RotationId)
    );
    for window_end in [0, NOW - 1, NOW, NOW + THIRTY_DAYS + 1, u64::MAX] {
        assert_eq!(
            table.offer_rotation(key(CONTACT), offer(1, TARGET, window_end), NOW),
            Err(RotationOfferError::Window),
            "window end {window_end}"
        );
    }
    assert_eq!(phase(&table, CONTACT), None, "refusals store nothing");
    assert_eq!(table.offer_rotation(key(CONTACT), good, NOW), Ok(()));
    assert_eq!(
        table.offer_rotation(key(CONTACT), offer(2, TARGET, NOW + THIRTY_DAYS), NOW),
        Ok(()),
        "exactly 30 days is accepted"
    );
}

#[test]
fn a_repeat_is_idempotent_a_new_offer_supersedes_and_a_withdraw_names_its_id() {
    let table = table();
    let first = offer(1, TARGET, NOW + 60);
    table
        .offer_rotation(key(CONTACT), first, NOW)
        .expect("offered");
    assert_eq!(
        table.offer_rotation(key(CONTACT), first, NOW + 1_000),
        Ok(()),
        "an exact repeat succeeds after its window"
    );
    assert_eq!(
        table.offer_rotation(key(CONTACT), offer(1, TARGET, NOW + 900), NOW + 1_000),
        Err(RotationOfferError::Window),
        "a changed window must be open"
    );
    let longer = offer(1, TARGET, NOW + 120);
    assert_eq!(table.offer_rotation(key(CONTACT), longer, NOW), Ok(()));
    assert_eq!(
        table.rotation_of(&key(CONTACT)),
        Some((longer, RotationPhase::Offered))
    );
    // The same id may go to another contact too.
    assert_eq!(table.offer_rotation(key(OTHER), first, NOW), Ok(()));
    let second = offer(2, TARGET, NOW + 60);
    table
        .offer_rotation(key(CONTACT), second, NOW)
        .expect("superseded");
    assert_eq!(
        table.withdraw_rotation(&key(CONTACT), [1; 16]),
        Ok(()),
        "an older id is not outstanding"
    );
    assert_eq!(phase(&table, CONTACT), Some(RotationPhase::Offered));
    assert_eq!(table.withdraw_rotation(&key(CONTACT), [2; 16]), Ok(()));
    assert_eq!(phase(&table, CONTACT), None);
    assert_eq!(table.withdraw_rotation(&key(CONTACT), [2; 16]), Ok(()));
    assert_eq!(phase(&table, OTHER), Some(RotationPhase::Offered));
}

#[test]
fn a_moved_contact_is_never_moved_back_by_an_offer_or_a_withdraw() {
    let table = table();
    let moved = offer(1, TARGET, NOW + 60);
    table
        .restore_rotation(key(CONTACT), moved, RotationPhase::Moved, NOW)
        .expect("restored");
    assert_eq!(
        table.offer_rotation(key(CONTACT), offer(2, TARGET, NOW + 60), NOW),
        Err(RotationOfferError::Accepted)
    );
    assert_eq!(
        table.offer_rotation(key(CONTACT), offer(1, 8, NOW + 60), NOW),
        Err(RotationOfferError::Accepted),
        "another target is another offer"
    );
    assert_eq!(
        table.withdraw_rotation(&key(CONTACT), [1; 16]),
        Err(RotationOfferError::Accepted)
    );
    assert_eq!(table.offer_rotation(key(CONTACT), moved, NOW), Ok(()));
    assert_eq!(phase(&table, CONTACT), Some(RotationPhase::Moved));
    assert!(table.contains(&key(CONTACT)), "control stays open");
}

#[test]
fn a_confirmation_blocks_changes_and_a_removal_drops_the_state() {
    for close_live in [false, true] {
        let table = table();
        let current = offer(1, TARGET, NOW + 60);
        table
            .offer_rotation(key(CONTACT), current, NOW)
            .expect("offered");
        let Confirmation::Lead(flight, _) = table.begin_confirmation(&key(CONTACT), &current, NOW)
        else {
            panic!("the first acceptance leads");
        };
        assert!(matches!(
            table.begin_confirmation(&key(CONTACT), &current, NOW),
            Confirmation::Follow(_)
        ));
        assert_eq!(
            table.offer_rotation(key(CONTACT), offer(2, TARGET, NOW + 60), NOW),
            Err(RotationOfferError::Confirming)
        );
        assert_eq!(
            table.withdraw_rotation(&key(CONTACT), [1; 16]),
            Err(RotationOfferError::Confirming)
        );
        assert_eq!(phase(&table, CONTACT), Some(RotationPhase::Offered));
        table.remove(key(CONTACT), close_live).expect("removed");
        assert_eq!(phase(&table, CONTACT), None);
        assert_eq!(
            table.finish_confirmation(&key(CONTACT), &flight, true),
            None,
            "the confirmed rotation is gone"
        );
        table.allow(key(CONTACT)).expect("re-added");
        assert_eq!(phase(&table, CONTACT), None, "a re-added key starts clean");
    }
}

#[test]
fn a_recorded_move_marks_only_the_same_offer_and_outlives_its_confirmation() {
    let table = table();
    let current = offer(1, TARGET, NOW + 60);
    table.mark_moved(&key(CONTACT), &current);
    assert_eq!(phase(&table, CONTACT), None, "no offer, nothing to mark");
    table
        .offer_rotation(key(CONTACT), current, NOW)
        .expect("offered");
    table.mark_moved(&key(CONTACT), &offer(2, TARGET, NOW + 60));
    table.mark_moved(&key(CONTACT), &offer(1, 8, NOW + 60));
    assert_eq!(phase(&table, CONTACT), Some(RotationPhase::Offered));
    // From Offered, also after the window: a later acceptance is settled.
    table.mark_moved(&key(CONTACT), &current);
    table.mark_moved(&key(CONTACT), &current);
    assert_eq!(phase(&table, CONTACT), Some(RotationPhase::Moved));
    assert!(matches!(
        table.begin_confirmation(&key(CONTACT), &current, NOW + 90),
        Confirmation::Settled(Answer::Accepted)
    ));

    // From Confirming: the hook's late refusal does not undo the record.
    let other = offer(3, TARGET, NOW + 60);
    table
        .offer_rotation(key(OTHER), other, NOW)
        .expect("offered");
    let Confirmation::Lead(flight, _) = table.begin_confirmation(&key(OTHER), &other, NOW) else {
        panic!("the first acceptance leads");
    };
    table.mark_moved(&key(OTHER), &other);
    assert_eq!(phase(&table, OTHER), Some(RotationPhase::Moved));
    assert_eq!(
        table.finish_confirmation(&key(OTHER), &flight, false),
        Some(true)
    );
    assert_eq!(phase(&table, OTHER), Some(RotationPhase::Moved));
}

#[test]
fn a_reapply_fills_an_empty_slot_and_changes_a_held_one_only_by_a_move() {
    use RotationPhase::{Moved, Offered};
    let table = table();
    let held = offer(1, TARGET, NOW + 60);
    assert_eq!(
        table.reapply_rotation(key(7), held, Moved, NOW),
        Err(RotationOfferError::NotActive)
    );
    assert_eq!(
        table.reapply_rotation(key(CONTACT), held, Offered, NOW),
        Ok(())
    );
    assert_eq!(table.rotation_of(&key(CONTACT)), Some((held, Offered)));
    let other = offer(2, TARGET, NOW + 90);
    for recorded in [Offered, Moved] {
        assert_eq!(
            table.reapply_rotation(key(CONTACT), other, recorded, NOW),
            Ok(())
        );
        assert_eq!(table.rotation_of(&key(CONTACT)), Some((held, Offered)));
    }
    // A recorded move marks the held offer, and a recorded offer never moves it back.
    for recorded in [Moved, Offered] {
        assert_eq!(
            table.reapply_rotation(key(CONTACT), held, recorded, NOW),
            Ok(())
        );
        assert_eq!(phase(&table, CONTACT), Some(Moved));
    }
    assert_eq!(table.reapply_rotation(key(OTHER), held, Moved, NOW), Ok(()));
    assert_eq!(phase(&table, OTHER), Some(Moved));
}

#[test]
fn a_reapply_keeps_a_running_confirmation() {
    let table = table();
    let current = offer(1, TARGET, NOW + 60);
    table
        .offer_rotation(key(CONTACT), current, NOW)
        .expect("offered");
    let Confirmation::Lead(flight, _) = table.begin_confirmation(&key(CONTACT), &current, NOW)
    else {
        panic!("the first acceptance leads");
    };
    table
        .reapply_rotation(key(CONTACT), current, RotationPhase::Offered, NOW)
        .expect("nothing to do");
    assert!(matches!(
        table.begin_confirmation(&key(CONTACT), &current, NOW),
        Confirmation::Follow(_)
    ));
    table
        .reapply_rotation(key(CONTACT), current, RotationPhase::Moved, NOW)
        .expect("moved");
    assert_eq!(phase(&table, CONTACT), Some(RotationPhase::Moved));
    assert_eq!(
        table.finish_confirmation(&key(CONTACT), &flight, false),
        Some(true)
    );
}

#[test]
fn a_restore_takes_past_windows_but_no_foreign_key() {
    let table = table();
    for phase in [RotationPhase::Offered, RotationPhase::Moved] {
        assert_eq!(
            table.restore_rotation(key(7), offer(1, TARGET, NOW + 1), phase, NOW),
            Err(RotationOfferError::NotActive)
        );
    }
    let past = offer(1, TARGET, NOW - 1);
    assert_eq!(
        table.restore_rotation(key(CONTACT), past, RotationPhase::Offered, NOW),
        Ok(())
    );
    assert!(matches!(
        table.begin_confirmation(&key(CONTACT), &past, NOW),
        Confirmation::Settled(Answer::WindowClosed)
    ));
}

/// A clock set back leaves windows further ahead than an offer may be given.
#[test]
fn a_restore_shortens_a_far_offer_and_keeps_a_moved_contact_as_recorded() {
    let table = table();
    let far = offer(1, TARGET, NOW + THIRTY_DAYS + 1_000);
    table
        .restore_rotation(key(CONTACT), far, RotationPhase::Offered, NOW)
        .expect("the offer is restored");
    assert_eq!(
        table.rotation_of(&key(CONTACT)),
        Some((offer(1, TARGET, NOW + THIRTY_DAYS), RotationPhase::Offered))
    );
    table
        .restore_rotation(key(OTHER), far, RotationPhase::Moved, NOW)
        .expect("the move is restored");
    assert_eq!(
        table.rotation_of(&key(OTHER)),
        Some((far, RotationPhase::Moved))
    );
}

#[test]
fn rotation_values_and_errors_print_no_key_and_no_id() {
    let shown = format!("{:?}", offer(0xAB, TARGET, 77));
    assert_eq!(shown, "RotationOffer { window_end: 77, .. }");
    for error in [
        RotationOfferError::Closed,
        RotationOfferError::NoConfirmation,
        RotationOfferError::NotActive,
        RotationOfferError::Target,
        RotationOfferError::RotationId,
        RotationOfferError::Window,
        RotationOfferError::Confirming,
        RotationOfferError::Accepted,
    ] {
        assert!(!error.to_string().contains(&key(TARGET).to_string()));
    }
}

#[tokio::test(start_paused = true)]
async fn a_late_or_missing_stream_shares_the_one_read_bound() {
    let started = tokio::time::Instant::now();
    let late = async {
        tokio::time::sleep(Duration::from_secs(4)).await;
        let stalled = Stalled {
            prefix: [0, 4],
            read_prefix: false,
        };
        Ok::<_, ()>(((), stalled))
    };
    let outcome = super::super::receive_request(late).await;
    assert!(matches!(outcome, Err(super::super::ReadFailure::Bound)));
    assert!(
        started.elapsed() < super::super::READ_BOUND + Duration::from_secs(1),
        "accept and read do not get a bound each"
    );

    let started = tokio::time::Instant::now();
    let never = std::future::pending::<Result<((), Stalled), ()>>();
    let outcome = super::super::receive_request(never).await;
    assert!(matches!(outcome, Err(super::super::ReadFailure::Bound)));
    assert!(started.elapsed() >= super::super::READ_BOUND);
}

/// Waits out the real read bound: a paused clock would also fire the idle timers of
/// the connections.
#[tokio::test(flavor = "multi_thread")]
async fn silent_peers_are_cut_and_their_control_slots_are_free_again() {
    timeout(WAIT, async {
        let contacts: Vec<PeerKey> = (2..7).map(key).collect();
        let mut server = bind(SERVER, &contacts, 4).await;
        let slots = ControlSlots::of();
        server.attach_control(ControlContext::new(slots.clone(), AdmissionGate::new()));
        let server_key = server.id();
        let mut harness = Harness::start(server);
        let address = harness.address;
        let mut tasks = tokio::task::JoinSet::new();
        let mut silent = Vec::new();
        for seed in 2..6_u8 {
            let client = bind(seed, &[server_key], 1).await;
            let connection = dial_control(&client, server_key, address).await;
            serve_next(&mut harness, &mut tasks).await;
            silent.push((client, connection));
        }
        assert!(!slots.has_capacity(), "four silent peers hold every slot");

        join_tasks(&mut tasks).await;
        assert!(slots.has_capacity(), "the cut peers left their slots");
        for (_, connection) in &silent {
            assert_closed_with_code(connection, super::super::PROTOCOL_CLOSE_CODE).await;
        }
        let client = bind(6, &[server_key], 1).await;
        let (answer, ()) = tokio::join!(
            exchange_control(&client, server_key, address, &Request::AskProof),
            serve_next(&mut harness, &mut tasks),
        );
        assert_eq!(answer, Ok(Answer::NoRotation));
        join_tasks(&mut tasks).await;
        client.close().await;
        for (client, connection) in silent {
            drop(connection);
            client.close().await;
        }
        harness.shutdown().await;
    })
    .await
    .expect("silent peers deadline");
}

/// A desk whose decision takes long enough for the gate to close.
struct ClosingDesk {
    gate: AdmissionGate,
    calls: Arc<AtomicUsize>,
}

impl RotationAnswers for ClosingDesk {
    fn answer<'a>(&'a self, _: PeerKey, _: Request, _: Gone<'a>) -> AnswerFuture<'a> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.gate.close();
            Answer::Accepted
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pause_or_removal_after_admission_gets_no_answer_and_a_moved_contact_does() {
    timeout(WAIT, async {
        let allowlist = Allowlist::new(&[key(CONTACT)]).expect("allowlist builds");
        let gate = AdmissionGate::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let desk = ClosingDesk {
            gate: gate.clone(),
            calls: Arc::clone(&calls),
        };
        let mut server = Endpoint::bind(
            &identity(SERVER),
            loopback(),
            allowlist.clone(),
            Limits::new(1).expect("limits build"),
        )
        .await
        .expect("server binds");
        server.attach_control(
            ControlContext::new(ControlSlots::of(), gate.clone()).with_desk(Some(Arc::new(desk))),
        );
        let server_key = server.id();
        let mut harness = Harness::start(server);
        let address = harness.address;
        let client = bind(CONTACT, &[server_key], 1).await;
        let mut tasks = tokio::task::JoinSet::new();

        // Paused between admission and request: the desk is not asked.
        let connection = dial_control(&client, server_key, address).await;
        let control = next_control(&mut harness).await;
        gate.close();
        spawn_control(&mut tasks, control, harness.stop.subscribe());
        assert_eq!(
            exchange_on(&connection, &Request::AskProof).await,
            Err(NetworkError::AccessDenied)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        join_tasks(&mut tasks).await;

        // Paused while the desk decides: its answer is not sent.
        gate.open();
        let (answer, ()) = tokio::join!(
            exchange_control(&client, server_key, address, &Request::AskProof),
            serve_next(&mut harness, &mut tasks),
        );
        assert_eq!(answer, Err(NetworkError::AccessDenied));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        join_tasks(&mut tasks).await;

        // Removed with live sessions kept: no answer either.
        gate.open();
        let connection = dial_control(&client, server_key, address).await;
        let control = next_control(&mut harness).await;
        allowlist.remove(key(CONTACT), false).expect("removed");
        spawn_control(&mut tasks, control, harness.stop.subscribe());
        assert_eq!(
            exchange_on(&connection, &Request::AskProof).await,
            Err(NetworkError::AccessDenied)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        join_tasks(&mut tasks).await;
        client.close().await;
        harness.shutdown().await;
    })
    .await
    .expect("second look deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_moved_contact_still_gets_its_control_answer() {
    timeout(WAIT, async {
        let allowlist = Allowlist::new(&[key(CONTACT)]).expect("allowlist builds");
        allowlist
            .restore_rotation(
                key(CONTACT),
                offer(1, TARGET, NOW),
                RotationPhase::Moved,
                NOW,
            )
            .expect("restored");
        let mut server = Endpoint::bind(
            &identity(SERVER),
            loopback(),
            allowlist,
            Limits::new(1).expect("limits build"),
        )
        .await
        .expect("server binds");
        server.attach_control(context());
        let server_key = server.id();
        let mut harness = Harness::start(server);
        let address = harness.address;
        let client = bind(CONTACT, &[server_key], 1).await;
        let mut tasks = tokio::task::JoinSet::new();
        let (answer, ()) = tokio::join!(
            exchange_control(&client, server_key, address, &Request::AskProof),
            serve_next(&mut harness, &mut tasks),
        );
        assert_eq!(answer, Ok(Answer::NoRotation));
        join_tasks(&mut tasks).await;
        client.close().await;
        harness.shutdown().await;
    })
    .await
    .expect("moved contact deadline");
}
