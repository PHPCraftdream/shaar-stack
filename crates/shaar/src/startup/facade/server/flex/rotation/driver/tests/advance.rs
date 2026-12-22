//! Advance: all targets or no offer, the expected key, the publish gate and two
//! calls at once.

use std::time::Duration;

use tokio::time::Instant;

use super::super::advance::GATE_BOUND;
use super::super::{GroupFailure, RotationStage, RotatorError};
use super::*;
use crate::startup::resources::maintain::MaintenanceCommand;
use crate::startup::resources::{PublicationControl, PublicationControlError};
use crate::{ControlError, PublicationFailure};

const WINDOW: Duration = Duration::from_secs(600);

#[tokio::test]
async fn one_failed_target_of_three_offers_nothing_until_its_group_is_cancelled() {
    let bench = Bench::new();
    let (first, third) = (Fake::new(T0, &[]), Fake::new(T2, &[]));
    bench.script.answer(0, first.server());
    bench.script.answer(2, third.server());
    let rotator = bench.open().await;
    let id = rotator
        .begin(fresh(&[A, B, C]), WINDOW)
        .await
        .expect("begun");

    assert_eq!(rotator.advance(id).await, Err(RotatorError::Targets));
    for tag in [A, B, C] {
        assert_eq!(bench.source.offer_to(tag), None, "nobody is offered");
    }
    let status = status(&rotator, id);
    assert_eq!(status.stage, RotationStage::Planned);
    let failures: Vec<_> = status.groups.iter().map(|group| group.failure).collect();
    assert_eq!(failures, [None, Some(GroupFailure::Host), None]);
    assert_eq!(progress(&rotator, id), [ContactProgress::Planned; 3]);
    assert!(first.table.contains(&key(A)), "admitted on its target");
    assert!(!first.table.contains(&key(B)));
    let request = bench.script.requests(0).remove(0);
    let hex: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(request.label, format!("r{hex}-0"));
    assert_eq!(request.expected, None);
    assert_eq!(request.contacts, [key(A)]);

    assert_eq!(rotator.cancel(id, &[key(B)]).await, Ok(Vec::new()));
    assert_eq!(rotator.advance(id).await, Ok(()));
    let target = |tag| bench.source.offer_to(tag).map(|offer| offer.target);
    assert_eq!(target(A), Some(first.key));
    assert_eq!(target(B), None);
    assert_eq!(target(C), Some(third.key));
    assert_eq!(
        bench.script.requests(1).len(),
        1,
        "a cancelled group is not asked"
    );
    let status = super::status(&rotator, id);
    assert_eq!(status.stage, RotationStage::Offered);
    assert!(status.groups.iter().all(|group| group.failure.is_none()));
    assert_eq!(status.groups[0].target, Some(first.key));
    assert_eq!(status.groups[1].target, None);
    rotator.close().await;
}

#[tokio::test]
async fn a_target_with_another_key_is_refused_and_never_replaces_the_recorded_one() {
    let bench = Bench::new();
    let (named, other) = (Fake::new(T0, &[]), Fake::new(T1, &[]));
    bench.script.answer(0, other.server());
    let rotator = bench.open().await;
    let planned = plan(&[A], &[RotationTarget::Key(named.key)]);
    let id = rotator.begin(planned, WINDOW).await.expect("begun");
    assert_eq!(status(&rotator, id).groups[0].target, Some(named.key));

    assert_eq!(rotator.advance(id).await, Err(RotatorError::Targets));
    let failure = |rotator: &Rotator| status(rotator, id).groups[0].failure;
    assert_eq!(failure(&rotator), Some(GroupFailure::WrongKey));
    assert_eq!(bench.source.offer_to(A), None);
    assert!(!other.table.contains(&key(A)), "nothing admitted on it");

    // The key named by the plan is still expected after a restart.
    rotator.close().await;
    let rotator = bench.open().await;
    // A key that does not belong to the handle it came with.
    bench.script.answer(
        0,
        TargetServer {
            key: named.key,
            control: other.control.clone(),
        },
    );
    assert_eq!(rotator.advance(id).await, Err(RotatorError::Targets));
    assert_eq!(failure(&rotator), Some(GroupFailure::WrongKey));
    for request in bench.script.requests(0) {
        assert_eq!(request.expected, Some(named.key));
    }
    bench.script.answer(0, named.server());
    assert_eq!(rotator.advance(id).await, Ok(()));
    let offered = bench.source.offer_to(A).expect("offered");
    assert_eq!(offered.target, named.key);

    // After the commit the recorded key is the expected one.
    bench.script.answer(0, other.server());
    assert_eq!(rotator.advance(id).await, Err(RotatorError::Targets));
    assert_eq!(failure(&rotator), Some(GroupFailure::WrongKey));
    assert_eq!(bench.source.offer_to(A), Some(offered));
    assert_eq!(status(&rotator, id).groups[0].target, Some(named.key));
    rotator.close().await;
}

#[tokio::test]
async fn a_key_that_is_a_contact_the_source_or_shared_by_two_groups_is_refused() {
    let bench = Bench::new();
    let shared = Fake::new(T0, &[]);
    let rotator = bench.open().await;
    let id = rotator.begin(fresh(&[A, B]), WINDOW).await.expect("begun");
    for wrong in [Fake::new(A, &[]).server(), bench.source.server()] {
        bench.script.answer(0, wrong);
        bench.script.answer(1, shared.server());
        assert_eq!(rotator.advance(id).await, Err(RotatorError::Targets));
        let groups = status(&rotator, id).groups;
        assert_eq!(groups[0].failure, Some(GroupFailure::WrongKey));
        assert_eq!(groups[1].failure, None);
    }
    bench.script.answer(0, shared.server());
    assert_eq!(rotator.advance(id).await, Err(RotatorError::Targets));
    let groups = status(&rotator, id).groups;
    assert_eq!(groups[1].failure, Some(GroupFailure::WrongKey));
    assert_eq!(bench.source.offer_to(A), None);
    assert_eq!(bench.source.offer_to(B), None);
    rotator.close().await;
}

#[tokio::test]
async fn a_contact_the_target_refuses_stops_the_offers() {
    let bench = Bench::new();
    let target = Fake::new(T0, &[A]);
    target
        .control
        .set_access(key(A), crate::KeyAccess::Refused)
        .expect("refused");
    bench.script.answer(0, target.server());
    let rotator = bench.open().await;
    let id = rotator.begin(fresh(&[A]), WINDOW).await.expect("begun");
    assert_eq!(rotator.advance(id).await, Err(RotatorError::Targets));
    assert_eq!(
        status(&rotator, id).groups[0].failure,
        Some(GroupFailure::Refused)
    );
    assert_eq!(bench.source.offer_to(A), None);
    rotator.close().await;
}

#[tokio::test]
async fn a_failed_publication_fails_the_gate_and_a_repeat_passes_it() {
    let bench = Bench::new();
    let target = Fake::new(T0, &[]);
    let (commands, mut received) = mpsc::channel(4);
    target
        .cell
        .install_publication(PublicationControl::from_commands(commands));
    tokio::spawn(async move {
        let mut answers = [Err(PublicationControlError::Failed)].into_iter();
        while let Some(MaintenanceCommand::Resume(reply)) = received.recv().await {
            let _ = reply.send(answers.next().unwrap_or(Ok(())));
        }
    });
    bench.script.answer(0, target.server());
    let rotator = bench.open().await;
    let id = rotator.begin(fresh(&[A]), WINDOW).await.expect("begun");

    assert_eq!(rotator.advance(id).await, Err(RotatorError::Targets));
    let failed = ControlError::Publication(PublicationFailure::Failed);
    assert_eq!(
        status(&rotator, id).groups[0].failure,
        Some(GroupFailure::Gate(failed))
    );
    assert_eq!(bench.source.offer_to(A), None);
    assert_eq!(rotator.advance(id).await, Ok(()));
    assert!(bench.source.offer_to(A).is_some());
    assert_eq!(status(&rotator, id).groups[0].failure, None);
    rotator.close().await;
}

#[tokio::test(start_paused = true)]
async fn a_publication_that_never_answers_ends_the_gate_at_its_bound() {
    let bench = Bench::new();
    let target = Fake::new(T0, &[]);
    // Kept open and never read.
    let (commands, _held) = mpsc::channel(4);
    target
        .cell
        .install_publication(PublicationControl::from_commands(commands));
    bench.script.answer(0, target.server());
    let rotator = bench.open().await;
    let id = rotator.begin(fresh(&[A]), WINDOW).await.expect("begun");
    let started = Instant::now();
    assert_eq!(rotator.advance(id).await, Err(RotatorError::Targets));
    assert!(started.elapsed() >= GATE_BOUND);
    assert_eq!(
        status(&rotator, id).groups[0].failure,
        Some(GroupFailure::Timeout)
    );
    assert_eq!(bench.source.offer_to(A), None);
    rotator.close().await;
}

fn sendable<T: Send>(_: &T) {}

#[tokio::test]
async fn a_second_advance_is_busy_and_a_disjoint_rotation_passes() {
    let bench = Bench::new();
    let target = Fake::new(T0, &[]);
    bench.script.answer(0, target.server());
    let rotator = bench.open().await;
    let first = rotator.begin(fresh(&[A]), WINDOW).await.expect("begun");
    assert_eq!(
        rotator.begin(fresh(&[A]), WINDOW).await,
        Err(RotatorError::ContactBusy { position: 0 })
    );
    let second = rotator.begin(fresh(&[B]), WINDOW).await.expect("disjoint");
    let (entered, mut calls) = mpsc::unbounded_channel();
    let release = Arc::new(Semaphore::new(0));
    *bench.script.held.lock().expect("held") = Some((entered, Arc::clone(&release)));

    let running = rotator.advance(first);
    sendable(&running);
    let (done, ()) = tokio::join!(running, async {
        calls.recv().await.expect("the host is asked");
        assert_eq!(rotator.advance(first).await, Err(RotatorError::Busy));
        assert_eq!(rotator.advance(second).await, Ok(()));
        assert!(bench.source.offer_to(B).is_some());
        assert_eq!(bench.source.offer_to(A), None);
        release.add_permits(1);
    });
    assert_eq!(done, Ok(()));
    assert!(bench.source.offer_to(A).is_some());
    // The claim is free again.
    assert_eq!(rotator.advance(first).await, Ok(()));
    assert_eq!(
        rotator.advance([7; 16]).await,
        Err(RotatorError::UnknownRotation)
    );
    rotator.close().await;
}
