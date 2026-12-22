//! What follows the offers: the view, cancel against acceptance, the window edges,
//! a restart, the hard cut, a lost answer, the file lock and redaction.

use std::time::Duration;

use tokio::time::sleep;

use super::super::super::desk::{Desk, RotationConfirm, acceptance_message};
use super::super::{RotationStage, RotatorError};
use super::*;
use crate::network::{Acceptance, Answer, Confirmation, Request, RotationAnswers};
use crate::{
    AllowList, Domain, RotationOfferError, RotationPhase, SdkError, Server, ServingState,
    SessionClose,
};

const WINDOW: Duration = Duration::from_secs(600);
const DAY: u64 = 24 * 60 * 60;

/// A rotation of A to T0, advanced.
async fn offered(bench: &Bench, rotator: &Rotator) -> ([u8; 16], Fake) {
    let target = Fake::new(T0, &[]);
    bench.script.answer(0, target.server());
    let id = rotator.begin(fresh(&[A]), WINDOW).await.expect("begun");
    rotator.advance(id).await.expect("advanced");
    (id, target)
}

#[tokio::test]
async fn the_view_follows_the_rotation_and_shows_what_is_down() {
    let bench = Bench::new();
    let target = Fake::new(T0, &[]);
    bench.script.answer(0, target.server());
    let rotator = bench.open().await;
    let mut view = rotator.watch();
    assert!(view.borrow_and_update().rotations.is_empty());

    let id = rotator.begin(fresh(&[A]), WINDOW).await.expect("begun");
    assert!(view.has_changed().expect("watched"));
    let planned = view.borrow_and_update().rotations[0].clone();
    assert_eq!(planned.id, id);
    assert_eq!(planned.source, bench.source.key);
    assert_eq!(planned.window_end, bench.now.load(Ordering::SeqCst) + 600);
    assert_eq!(planned.stage, RotationStage::Planned);
    assert!(!planned.source_down);
    assert_eq!(planned.groups[0].target, None);
    assert!(!planned.groups[0].target_down);
    assert_eq!(
        planned.groups[0].contacts,
        [(key(A), ContactProgress::Planned)]
    );

    rotator.advance(id).await.expect("advanced");
    let status = view.borrow_and_update().rotations[0].clone();
    assert_eq!(status.stage, RotationStage::Offered);
    assert_eq!(status.groups[0].target, Some(target.key));
    assert!(!status.groups[0].target_down);
    assert_eq!(
        status.groups[0].contacts,
        [(key(A), ContactProgress::Offered)]
    );

    // The acceptance comes over the hook, not over the rotator.
    let offer = bench.source.offer_to(A).expect("offered");
    let hook = rotator.handle.confirm_hook(bench.source.key);
    assert!(hook.confirm(key(A), offer).await);
    assert!(view.has_changed().expect("watched"));
    let status = view.borrow_and_update().rotations[0].clone();
    assert_eq!(status.stage, RotationStage::Finished);
    assert_eq!(
        status.groups[0].contacts,
        [(key(A), ContactProgress::Moved)]
    );
    assert_eq!(
        bench.source.control.rotation(&key(A)),
        Some((offer, RotationPhase::Moved)),
        "the live Server is told of the recorded move"
    );

    // A stop shows at the next look.
    target.cell.stopped();
    bench.source.cell.stopped();
    let status = super::status(&rotator, id);
    assert!(status.source_down);
    assert!(status.groups[0].target_down);
    assert_eq!(target.control.state(), ServingState::Stopped);

    rotator.forget(id).await.expect("forgotten");
    assert!(rotator.watch().borrow().rotations.is_empty());
    rotator.close().await;
}

#[tokio::test]
async fn a_cancel_and_an_acceptance_exclude_each_other() {
    let bench = Bench::new();
    let target = Fake::new(T0, &[]);
    bench.script.answer(0, target.server());
    bench.script.answer(1, Fake::new(T1, &[]).server());
    let rotator = bench.open().await;
    let id = rotator.begin(fresh(&[A, B]), WINDOW).await.expect("begun");
    rotator.advance(id).await.expect("advanced");
    let first = bench.source.offer_to(A).expect("offered");
    let second = bench.source.offer_to(B).expect("offered");
    let hook = rotator.handle.confirm_hook(bench.source.key);

    assert!(hook.confirm(key(A), first).await);
    assert_eq!(rotator.cancel(id, &[key(A), key(B)]).await, Ok(vec![0]));
    assert!(!hook.confirm(key(B), second).await);
    assert_eq!(
        progress(&rotator, id),
        [ContactProgress::Moved, ContactProgress::Cancelled]
    );
    assert_eq!(bench.source.offer_to(B), None, "withdrawn");
    assert_eq!(
        rotator.cancel(id, &[key(C)]).await,
        Err(RotatorError::UnknownContact { position: 0 })
    );
    rotator.close().await;
}

#[tokio::test(start_paused = true)]
async fn a_cancel_is_repeated_while_the_server_confirms() {
    let bench = Bench::new();
    let rotator = bench.open().await;
    let (id, _target) = offered(&bench, &rotator).await;
    let offer = bench.source.offer_to(A).expect("offered");
    let now = bench.now.load(Ordering::SeqCst);
    let Confirmation::Lead(flight, _) = bench.source.table.begin_confirmation(&key(A), &offer, now)
    else {
        panic!("the first acceptance leads");
    };
    assert_eq!(
        rotator.cancel(id, &[key(A)]).await,
        Err(RotatorError::Offer(RotationOfferError::Confirming)),
        "a confirmation that never ends is reported"
    );
    let contacts = [key(A)];
    let (done, ()) = tokio::join!(rotator.cancel(id, &contacts), async {
        sleep(Duration::from_millis(250)).await;
        bench
            .source
            .table
            .finish_confirmation(&key(A), &flight, false);
    });
    assert_eq!(done, Ok(Vec::new()));
    assert_eq!(bench.source.offer_to(A), None);
    rotator.close().await;
}

#[tokio::test]
async fn the_window_bounds_begin_and_advance() {
    let bench = Bench::new();
    let rotator = bench.open().await;
    for seconds in [0, 30 * DAY + 1] {
        assert_eq!(
            rotator
                .begin(fresh(&[A]), Duration::from_secs(seconds))
                .await,
            Err(RotatorError::Window)
        );
    }
    let target = Fake::new(T0, &[]);
    bench.script.answer(0, target.server());
    let id = rotator.begin(fresh(&[A]), WINDOW).await.expect("begun");
    let end = status(&rotator, id).window_end;

    bench.now.store(end, Ordering::SeqCst);
    assert_eq!(rotator.advance(id).await, Err(RotatorError::Window));
    assert!(bench.script.requests(0).is_empty());
    bench.now.store(end - 1, Ordering::SeqCst);
    assert_eq!(rotator.advance(id).await, Ok(()));
    assert_eq!(progress(&rotator, id), [ContactProgress::Offered]);

    bench.now.store(end, Ordering::SeqCst);
    assert_eq!(progress(&rotator, id), [ContactProgress::WindowClosed]);
    assert_eq!(status(&rotator, id).stage, RotationStage::Finished);
    assert_eq!(rotator.advance(id).await, Ok(()));
    assert_eq!(
        bench.script.requests(0).len(),
        1,
        "a lapsed offer needs no target"
    );
    rotator.close().await;
}

#[tokio::test]
async fn a_restart_between_the_commit_and_the_offers_is_repaired_by_advance() {
    let bench = Bench::new();
    let rotator = bench.open().await;
    // The source does not run: the commit is written and nothing is offered.
    bench.script.stop(bench.source.key);
    let (id, target) = offered(&bench, &rotator).await;
    assert_eq!(bench.source.offer_to(A), None);
    assert_eq!(progress(&rotator, id), [ContactProgress::Offered]);
    assert!(status(&rotator, id).source_down);
    rotator.close().await;

    let rotator = bench.open().await;
    assert_eq!(status(&rotator, id).groups[0].target, Some(target.key));
    bench.script.run(bench.source.server());
    // The restarted target admits nobody yet.
    let restarted = Fake::new(T0, &[]);
    bench.script.answer(0, restarted.server());
    assert_eq!(rotator.advance(id).await, Ok(()));
    let offer = bench.source.offer_to(A).expect("offered");
    assert_eq!(offer.target, target.key);
    assert!(restarted.table.contains(&key(A)), "it has still to accept");
    let request = bench.script.requests(0).pop().expect("asked again");
    assert_eq!(request.expected, Some(target.key));
    assert_eq!(request.contacts, [key(A)]);

    // Once moved, the contact list of the target is the program's own.
    let hook = rotator.handle.confirm_hook(bench.source.key);
    assert!(hook.confirm(key(A), offer).await);
    let restarted = Fake::new(T0, &[]);
    bench.script.answer(0, restarted.server());
    assert_eq!(rotator.advance(id).await, Ok(()));
    let request = bench.script.requests(0).pop().expect("asked again");
    assert_eq!(request.contacts, [key(A)]);
    assert!(!restarted.table.contains(&key(A)));
    rotator.close().await;
}

#[tokio::test]
async fn attach_restores_the_open_and_moved_contacts_and_keeps_the_cut_ones_out() {
    let bench = Bench::new();
    for (group, tag) in [T0, T1, T2].into_iter().enumerate() {
        bench.script.answer(group, Fake::new(tag, &[]).server());
    }
    let rotator = bench.open().await;
    let id = rotator
        .begin(fresh(&[A, B, C]), WINDOW)
        .await
        .expect("begun");
    rotator.advance(id).await.expect("advanced");
    let offers = [A, B, C].map(|tag| bench.source.offer_to(tag).expect("offered"));
    let hook = rotator.handle.confirm_hook(bench.source.key);
    assert!(hook.confirm(key(A), offers[0]).await);
    rotator
        .cut(id, key(B), SessionClose::CloseLive)
        .await
        .expect("cut");
    assert!(!bench.source.table.contains(&key(B)), "removed at once");

    let build = async |allowed: &[u16]| {
        let allow = AllowList::new(allowed.iter().map(|&tag| key(tag))).expect("a list");
        let builder = Server::builder(identity(SOURCE))
            .allow(allow)
            .forward_to("127.0.0.1:9".parse().expect("a loopback target"));
        rotator
            .attach(builder)
            .await
            .expect("attached")
            .build()
            .expect("the Server builds")
    };
    let server = build(&[A, B, C]).await;
    let mut listed = vec![key(A), key(C)];
    listed.sort_unstable();
    assert_eq!(server.allow.keys(), listed);
    let mut restored = server.rotation.restored.clone();
    restored.sort_by_key(|&(contact, ..)| contact);
    let mut expected = vec![
        (key(A), offers[0], RotationPhase::Moved),
        (key(C), offers[2], RotationPhase::Offered),
    ];
    expected.sort_by_key(|&(contact, ..)| contact);
    assert_eq!(restored, expected);
    // A contact the program no longer lists is not restored, so the start succeeds.
    let server = build(&[C]).await;
    assert_eq!(server.rotation.restored.len(), 1);
    rotator.close().await;
}

/// The answer of `desk` to the acceptance that the contact A sends for `offer`.
async fn answer(desk: &Desk, offer: &RotationOffer) -> Answer {
    let message = acceptance_message(offer, &key(SOURCE), &key(A));
    let request = Request::Accept(Acceptance {
        rotation_id: offer.rotation_id,
        new: *offer.target.as_bytes(),
        signature: *identity(A).sign(Domain::Control, &message).as_bytes(),
    });
    desk.answer(key(A), request, Box::pin(std::future::pending()))
        .await
}

/// A hook whose answer is lost: it refuses after `inner` recorded the acceptance, or
/// at once while the record is still queued.
fn losing(inner: impl RotationConfirm, written_first: bool) -> impl RotationConfirm {
    move |contact: PeerKey, offer: RotationOffer| {
        // Queued at the call; the future is dropped at once unless awaited.
        let queued = inner.confirm(contact, offer);
        let awaited = written_first.then_some(queued);
        async move {
            if let Some(recorded) = awaited {
                assert!(recorded.await);
            }
            false
        }
    }
}

/// The hook answer is lost after the record was written: the retry is accepted
/// inside the window and after it, without a restart.
///
/// The clock is paused, so the desk's 3 s bound cannot run out while the journal is
/// written: a paused clock does not advance while a blocking task runs.
#[tokio::test(start_paused = true)]
async fn a_recorded_move_whose_answer_was_lost_is_accepted_also_after_the_window() {
    for written_first in [true, false] {
        let bench = Bench::new();
        let rotator = bench.open().await;
        let (id, _target) = offered(&bench, &rotator).await;
        let offer = bench.source.offer_to(A).expect("offered");
        let inner = rotator.handle.confirm_hook(bench.source.key);
        let desk = Desk::new(
            identity(SOURCE),
            bench.source.table.clone(),
            Arc::new(losing(inner, written_first)),
            Duration::from_secs(300),
            bench.clock(),
        );
        let first = answer(&desk, &offer).await;
        if written_first {
            assert_eq!(first, Answer::Accepted, "the record came first");
        } else {
            assert_eq!(first, Answer::Refused, "the hook gave up first");
        }
        // Behind the queued acceptance: it is recorded when this returns.
        rotator.handle.snapshot().await.expect("snapshot");
        assert_eq!(progress(&rotator, id), [ContactProgress::Moved]);
        assert_eq!(
            bench.source.control.rotation(&key(A)),
            Some((offer, RotationPhase::Moved))
        );
        assert_eq!(answer(&desk, &offer).await, Answer::Accepted);
        bench.now.store(offer.window_end + 1, Ordering::SeqCst);
        assert_eq!(answer(&desk, &offer).await, Answer::Accepted);
        rotator.close().await;
    }
}

#[tokio::test]
async fn a_cut_concerns_the_old_key_only() {
    let bench = Bench::new();
    bench.script.answer(0, Fake::new(T0, &[]).server());
    bench.script.answer(1, Fake::new(T1, &[]).server());
    let rotator = bench.open().await;
    let id = rotator.begin(fresh(&[A, B]), WINDOW).await.expect("begun");
    rotator.advance(id).await.expect("advanced");
    let offer = bench.source.offer_to(A).expect("offered");
    let hook = rotator.handle.confirm_hook(bench.source.key);
    assert!(hook.confirm(key(A), offer).await);
    for tag in [A, B] {
        rotator
            .cut(id, key(tag), SessionClose::KeepLive)
            .await
            .expect("cut");
        assert!(!bench.source.table.contains(&key(tag)));
    }
    assert_eq!(
        progress(&rotator, id),
        [ContactProgress::MovedCut, ContactProgress::Cut]
    );
    rotator.close().await;

    // After a restart the moved contact is still one of its target's.
    let rotator = bench.open().await;
    let (first, second) = (Fake::new(T0, &[]), Fake::new(T1, &[]));
    bench.script.answer(0, first.server());
    bench.script.answer(1, second.server());
    assert_eq!(rotator.advance(id).await, Ok(()));
    let request = bench.script.requests(0).pop().expect("asked again");
    assert_eq!(request.contacts, [key(A)]);
    assert!(
        !first.table.contains(&key(A)),
        "the program's list decides about a moved contact"
    );
    assert_eq!(
        bench.script.requests(1).len(),
        1,
        "a contact cut while only offered needs no target"
    );
    rotator.close().await;
}

#[tokio::test]
async fn a_window_that_closes_while_a_target_is_prepared_offers_nothing() {
    let bench = Bench::new();
    bench.script.answer(0, Fake::new(T0, &[]).server());
    let rotator = bench.open().await;
    let id = rotator.begin(fresh(&[A]), WINDOW).await.expect("begun");
    let end = status(&rotator, id).window_end;
    let (entered, mut calls) = mpsc::unbounded_channel();
    let release = Arc::new(Semaphore::new(0));
    *bench.script.held.lock().expect("held") = Some((entered, Arc::clone(&release)));
    let (done, ()) = tokio::join!(rotator.advance(id), async {
        calls.recv().await.expect("the host is asked");
        bench.now.store(end, Ordering::SeqCst);
        release.add_permits(1);
    });
    assert_eq!(done, Err(RotatorError::Window));
    assert_eq!(bench.source.offer_to(A), None);
    assert_eq!(progress(&rotator, id), [ContactProgress::Planned]);
    rotator.close().await;
}

#[tokio::test]
async fn a_clock_set_back_does_not_strand_a_recorded_offer() {
    let bench = Bench::new();
    bench.script.answer(0, Fake::new(T0, &[]).server());
    let real = bench.now.load(Ordering::SeqCst);
    // The clock runs 40 days ahead while the rotation is recorded.
    bench.now.store(real + 40 * DAY, Ordering::SeqCst);
    let rotator = bench.open().await;
    bench.script.stop(bench.source.key);
    let id = rotator.begin(fresh(&[A]), WINDOW).await.expect("begun");
    rotator.advance(id).await.expect("recorded");

    bench.now.store(real, Ordering::SeqCst);
    bench.script.run(bench.source.server());
    assert_eq!(rotator.advance(id).await, Ok(()));
    let offer = bench.source.offer_to(A).expect("offered");
    assert!(offer.window_end <= unix_now() + 30 * DAY);
    rotator.close().await;
}

#[tokio::test]
async fn a_hook_set_after_attach_is_refused_at_build() {
    let bench = Bench::new();
    let rotator = bench.open().await;
    let builder = || {
        Server::builder(identity(SOURCE))
            .forward_to("127.0.0.1:9".parse().expect("a loopback target"))
    };
    let other = |_: PeerKey, _: RotationOffer| std::future::ready(true);
    let replaced = rotator
        .attach(builder())
        .await
        .expect("attached")
        .rotation_confirm(other)
        .build();
    assert!(matches!(
        replaced,
        Err(SdkError::Setup(message)) if message.contains("journal hook")
    ));
    // A hook set before attach is replaced by the journal's.
    let attached = rotator
        .attach(builder().rotation_confirm(other))
        .await
        .expect("attached");
    assert!(attached.build().is_ok());
    rotator.close().await;
}

#[tokio::test]
async fn one_rotator_owns_a_journal_file() {
    let bench = Bench::new();
    let rotator = bench.open().await;
    let second = || Rotator::open(bench.scratch.journal(), Arc::clone(&bench.script));
    assert!(matches!(second().await, Err(RotatorError::Locked)));
    let hook = rotator.handle.confirm_hook(bench.source.key);
    rotator.close().await;
    // A hook that a running Server still holds keeps no file.
    let reopened = second().await.expect("the file is free");
    let offer = RotationOffer {
        rotation_id: [1; 16],
        target: key(T0),
        window_end: unix_now() + 600,
    };
    assert!(!hook.confirm(key(A), offer).await);
    reopened.close().await;
    std::fs::write(bench.scratch.journal(), "version: [").expect("fixture file");
    assert!(matches!(second().await, Err(RotatorError::Content)));
}

#[tokio::test]
async fn neither_debug_nor_errors_print_a_key_or_an_id() {
    let bench = Bench::new();
    let rotator = bench.open().await;
    let (id, target) = offered(&bench, &rotator).await;
    let request = bench.script.requests(0).remove(0);
    let view = rotator.watch().borrow().clone();
    let mut printed = format!("{view:?} {request:?} {:?} {rotator:?}", target.server());
    for error in [
        rotator.advance([9; 16]).await,
        rotator.cancel(id, &[key(B)]).await.map(drop),
        rotator.forget(id).await,
    ] {
        let error = error.expect_err("refused");
        printed.push_str(&format!(" {error} {error:?}"));
    }
    let hex: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
    for secret in [
        key(SOURCE).to_string(),
        key(A).to_string(),
        key(T0).to_string(),
        hex,
        format!("{id:?}"),
        "PeerKey".to_owned(),
    ] {
        assert!(!printed.contains(&secret), "{printed}");
    }
    rotator.close().await;
}
