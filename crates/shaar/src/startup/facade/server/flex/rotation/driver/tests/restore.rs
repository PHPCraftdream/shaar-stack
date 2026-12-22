//! What a program puts back after the fact: a lifted cut, and the recorded state
//! of a key that left the allow list of a running source.

use std::time::Duration;

use futures::FutureExt;
use tokio::time::timeout;

use super::super::RotatorError;
use super::loopback::{contact, echo, host_server, moves, served, started, stop};
use super::*;
use crate::startup::facade::tests::direct::WAIT;
use crate::{RotationConfirm, RotationOfferError, RotationPhase, SessionClose};

const WINDOW: Duration = Duration::from_secs(600);
const HOME: u16 = 0x200;
const PEER: u16 = 0x201;
const NEW: u16 = 0x202;

/// A rotation of `chosen`, each to a key of its own, advanced.
async fn offered(bench: &Bench, rotator: &Rotator, chosen: &[u16]) -> [u8; 16] {
    for (group, tag) in (0..chosen.len()).zip([T0, T1, T2]) {
        bench.script.answer(group, Fake::new(tag, &[]).server());
    }
    let id = rotator.begin(fresh(chosen), WINDOW).await.expect("begun");
    rotator.advance(id).await.expect("advanced");
    id
}

/// Removes the key of `tag` from the source and allows it again.
fn removed_and_allowed(bench: &Bench, tag: u16) {
    let control = &bench.source.control;
    control
        .remove_key(key(tag), SessionClose::KeepLive)
        .expect("removed");
    control.allow_key(key(tag)).expect("allowed");
}

#[tokio::test]
async fn a_lifted_contact_joins_a_new_change_beside_a_moved_one() {
    let bench = Bench::new();
    let rotator = bench.open().await;
    let id = offered(&bench, &rotator, &[A, B]).await;
    let moved = bench.source.offer_to(B).expect("offered");
    let hook = rotator.handle.confirm_hook(bench.source.key);
    assert!(hook.confirm(key(B), moved).await);
    let cut = rotator.cut(id, key(A), SessionClose::KeepLive).await;
    assert_eq!(cut, Ok(()));
    assert_eq!(
        rotator.begin(fresh(&[A]), WINDOW).await,
        Err(RotatorError::ContactNotActive { position: 0 })
    );

    assert_eq!(rotator.lift_cut(id, key(A)).await, Ok(()));
    let stand = [ContactProgress::Cancelled, ContactProgress::Moved];
    assert_eq!(progress(&rotator, id), stand);
    bench.source.control.allow_key(key(A)).expect("allowed");
    bench.script.answer(0, Fake::new(T2, &[]).server());
    let next = rotator.begin(fresh(&[A]), WINDOW).await.expect("begun");
    rotator.advance(next).await.expect("advanced");
    let offer = bench.source.offer_to(A).expect("offered again");
    assert_eq!(offer.rotation_id, next);

    rotator.close().await;
    let rotator = bench.open().await;
    assert_eq!(progress(&rotator, id), stand);
    let journal = rotator.handle.snapshot().await.expect("snapshot");
    assert!(journal.cuts(bench.source.key).is_empty());
    let kept = (key(B), moved, RotationPhase::Moved);
    assert!(journal.restore(bench.source.key).contains(&kept));
    rotator.close().await;
}

#[tokio::test]
async fn a_lift_admits_nobody_and_survives_a_restart() {
    let bench = Bench::new();
    let rotator = bench.open().await;
    let id = offered(&bench, &rotator, &[A]).await;
    let cut = rotator.cut(id, key(A), SessionClose::KeepLive).await;
    assert_eq!(cut, Ok(()));
    assert_eq!(rotator.lift_cut(id, key(A)).await, Ok(()));
    assert!(!bench.source.table.contains(&key(A)), "the program admits");
    assert_eq!(bench.source.offer_to(A), None);
    rotator.close().await;

    let rotator = bench.open().await;
    assert_eq!(progress(&rotator, id), [ContactProgress::Cancelled]);
    assert_eq!(rotator.lift_cut(id, key(A)).await, Ok(()), "a repeat");
    let journal = rotator.handle.snapshot().await.expect("snapshot");
    assert!(journal.cuts(bench.source.key).is_empty());
    assert_eq!(
        rotator.lift_cut([9; 16], key(A)).await,
        Err(RotatorError::UnknownRotation)
    );
    assert_eq!(
        rotator.lift_cut(id, key(B)).await,
        Err(RotatorError::UnknownContact { position: 0 })
    );

    // The cut of a moved contact is final.
    let id = offered(&bench, &rotator, &[B]).await;
    let offer = bench.source.offer_to(B).expect("offered");
    let hook = rotator.handle.confirm_hook(bench.source.key);
    assert!(hook.confirm(key(B), offer).await);
    let cut = rotator.cut(id, key(B), SessionClose::KeepLive).await;
    assert_eq!(cut, Ok(()));
    assert_eq!(
        rotator.lift_cut(id, key(B)).await,
        Err(RotatorError::ContactNotActive { position: 0 })
    );
    assert_eq!(progress(&rotator, id), [ContactProgress::MovedCut]);
    rotator.close().await;
}

/// The source of a real program, over loopback: its data sessions are what counts.
#[tokio::test]
async fn a_removed_and_allowed_moved_contact_is_moved_again() {
    let scratch = Scratch::create();
    let script = Arc::new(Script::default());
    let new = started(echo(NEW, &[])).await;
    script.answer(0, host_server(&new));
    let rotator = Rotator::open(scratch.journal(), Arc::clone(&script))
        .await
        .expect("opened");
    let builder = rotator.attach(echo(HOME, &[PEER])).await.expect("attached");
    let home = started(builder).await;
    script.run(host_server(&home));
    let mut peer = contact(PEER).await;
    let known = [Contact {
        key: key(PEER),
        state: ContactState::Active,
    }];
    let planned = plan_rotation(&RotationRequest {
        source: key(HOME),
        contacts: &known,
        chosen: &[key(PEER)],
        grouping: Grouping::PerContact,
        targets: &[RotationTarget::Fresh],
        bounds: RotationBounds::DEFAULT,
    })
    .expect("plan");
    let id = rotator
        .begin(planned, Duration::from_secs(3600))
        .await
        .expect("begun");
    rotator.advance(id).await.expect("advanced");
    moves(&peer, &home, &new).await;
    assert!(!served(&peer, &home).await, "moved: no data session");

    let control = home.control();
    control
        .remove_key(key(PEER), SessionClose::CloseLive)
        .expect("removed");
    control.allow_key(key(PEER)).expect("allowed");
    assert_eq!(control.rotation(&key(PEER)), None);
    assert!(served(&peer, &home).await, "nothing marks it yet");

    let reapplied = rotator.reapply(home.address(), &[key(PEER)]).await;
    assert_eq!(reapplied, Ok(()));
    let phase = control.rotation(&key(PEER)).map(|(_, phase)| phase);
    assert_eq!(phase, Some(RotationPhase::Moved));
    assert!(!served(&peer, &home).await, "moved again");
    // It still learns where it moved.
    moves(&peer, &home, &new).await;

    peer.request_stop();
    timeout(WAIT, peer.wait())
        .await
        .expect("the joined stop resolves in time")
        .expect("the joined stop is clean");
    stop(home).await;
    stop(new).await;
    rotator.close().await;
}

#[tokio::test]
async fn a_moved_contact_allowed_after_the_start_is_marked() {
    let bench = Bench::new();
    let rotator = bench.open().await;
    offered(&bench, &rotator, &[A]).await;
    let offer = bench.source.offer_to(A).expect("offered");
    let hook = rotator.handle.confirm_hook(bench.source.key);
    assert!(hook.confirm(key(A), offer).await);

    // The source starts again without the key, which its program allows later.
    let later = Fake::new(SOURCE, &[B, C]);
    bench.script.run(later.server());
    later.control.allow_key(key(A)).expect("allowed");
    assert_eq!(later.control.rotation(&key(A)), None);
    assert_eq!(rotator.reapply(later.key, &[key(A)]).await, Ok(()));
    assert_eq!(
        later.control.rotation(&key(A)),
        Some((offer, RotationPhase::Moved))
    );
    rotator.close().await;
}

#[tokio::test]
async fn a_moved_contact_that_was_cut_and_is_allowed_again_is_moved() {
    let bench = Bench::new();
    let rotator = bench.open().await;
    let id = offered(&bench, &rotator, &[A]).await;
    let offer = bench.source.offer_to(A).expect("offered");
    let hook = rotator.handle.confirm_hook(bench.source.key);
    assert!(hook.confirm(key(A), offer).await);
    let cut = rotator.cut(id, key(A), SessionClose::KeepLive).await;
    assert_eq!(cut, Ok(()));
    let source = bench.source.key;
    // Not admitted: it is as the cut left it.
    assert_eq!(rotator.reapply(source, &[key(A)]).await, Ok(()));
    assert_eq!(bench.source.control.rotation(&key(A)), None);

    bench.source.control.allow_key(key(A)).expect("allowed");
    assert_eq!(rotator.reapply(source, &[key(A)]).await, Ok(()));
    assert_eq!(
        bench.source.control.rotation(&key(A)),
        Some((offer, RotationPhase::Moved))
    );
    // A start still keeps it out.
    let journal = rotator.handle.snapshot().await.expect("snapshot");
    assert!(journal.restore(source).is_empty());
    assert_eq!(journal.cuts(source), [key(A)]);
    rotator.close().await;
}

#[tokio::test]
async fn reapply_gives_back_an_open_offer_and_nothing_for_cancelled_or_cut() {
    let bench = Bench::new();
    let rotator = bench.open().await;
    let id = offered(&bench, &rotator, &[A, B, C]).await;
    let open = bench.source.offer_to(A).expect("offered");
    assert_eq!(rotator.cancel(id, &[key(B)]).await, Ok(Vec::new()));
    let cut = rotator.cut(id, key(C), SessionClose::KeepLive).await;
    assert_eq!(cut, Ok(()));
    for tag in [A, B, C] {
        removed_and_allowed(&bench, tag);
    }

    let all = [A, B, C].map(key);
    assert_eq!(rotator.reapply(bench.source.key, &all).await, Ok(()));
    assert_eq!(
        bench.source.control.rotation(&key(A)),
        Some((open, RotationPhase::Offered))
    );
    assert_eq!(bench.source.offer_to(B), None);
    assert_eq!(bench.source.offer_to(C), None);

    // A contact that is not named is left as it is.
    removed_and_allowed(&bench, A);
    let others = [key(B)];
    assert_eq!(rotator.reapply(bench.source.key, &others).await, Ok(()));
    assert_eq!(bench.source.offer_to(A), None);
    rotator.close().await;
}

#[tokio::test]
async fn reapply_refuses_an_unlisted_contact_and_ignores_a_stopped_source() {
    let bench = Bench::new();
    let rotator = bench.open().await;
    offered(&bench, &rotator, &[A, B]).await;
    removed_and_allowed(&bench, B);
    bench
        .source
        .control
        .remove_key(key(A), SessionClose::KeepLive)
        .expect("removed");
    let source = bench.source.key;
    assert_eq!(
        rotator.reapply(source, &[key(A), key(B)]).await,
        Err(RotatorError::Offer(RotationOfferError::NotActive))
    );
    assert!(bench.source.offer_to(B).is_some(), "the others are applied");
    assert_eq!(bench.source.offer_to(A), None);

    // A key that is no source, no contact at all, a stopped and an absent source.
    assert_eq!(rotator.reapply(key(C), &[key(A)]).await, Ok(()));
    assert_eq!(rotator.reapply(source, &[]).await, Ok(()));
    bench.source.cell.stopped();
    assert_eq!(rotator.reapply(source, &[key(A)]).await, Ok(()));
    bench.script.stop(source);
    assert_eq!(rotator.reapply(source, &[key(A)]).await, Ok(()));
    rotator.close().await;
}

#[tokio::test]
async fn reapply_of_many_contacts_is_one_command() {
    let bench = Bench::new();
    let rotator = bench.open().await;
    offered(&bench, &rotator, &[A, B]).await;
    removed_and_allowed(&bench, A);
    removed_and_allowed(&bench, B);
    // More contacts than the queue holds commands, the recorded ones last.
    let mut contacts: Vec<PeerKey> = (0x300..0x364).map(key).collect();
    contacts.extend([key(A), key(B)]);
    // Polled once and dropped: only what that poll queued is still done.
    let call = rotator.reapply(bench.source.key, &contacts);
    assert!(call.now_or_never().is_none());
    rotator.handle.snapshot().await.expect("behind it");
    assert!(bench.source.offer_to(A).is_some());
    assert!(bench.source.offer_to(B).is_some());
    rotator.close().await;
}
