//! What a resume waiter is told and holds: an empty address list is a failure,
//! and a caller that gave up takes no place among the bounded waiters, whose
//! superseded publication is retried without stalling the loop.

use iroh::EndpointAddr;

use super::super::*;
use super::*;

/// Polls `future` once, so that its command is queued; it stays pending.
async fn queue<F: std::future::Future>(future: &mut std::pin::Pin<Box<F>>) {
    std::future::poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending(), "answered too early");
        std::task::Poll::Ready(())
    })
    .await;
}

/// The publisher signs nothing for an empty list and answers success; a resume
/// reports it, both when the loop is idle and for the publication it forces.
#[tokio::test]
async fn a_resume_of_an_empty_address_list_is_a_typed_failure() {
    let seed = 0xD9;
    let mut rig = rig(seed, PublishAddress::Plain, None).await;
    use crate::{PublicationOutcome, ServerEvent};
    let (sender, mut events) = tokio::sync::broadcast::channel(8);
    tokio::time::timeout(BUDGET, control(&rig).observe(sender.downgrade()))
        .await
        .expect("the observer is installed in time")
        .expect("maintenance installed the observer");
    for (retry_step, delay) in [(0, 2), (1, 10)] {
        let (source, transaction, _) = tokio::time::timeout(BUDGET, hold_next_put(&mut rig))
            .await
            .expect("the PUT arrives in time");
        rig.peer.reject(source, &transaction).await;
        assert_eq!(
            tokio::time::timeout(BUDGET, events.recv())
                .await
                .expect("the failure event in time")
                .expect("no lag or closure"),
            ServerEvent::Publication(PublicationOutcome::Failing { retry_step })
        );
        advance_clock(Duration::from_secs(delay)).await;
    }
    acknowledge_next_put(&mut rig, seed).await;
    published_generation(&rig).await;
    assert_eq!(
        tokio::time::timeout(BUDGET, events.recv())
            .await
            .expect("the first publication event in time")
            .expect("no lag or closure"),
        ServerEvent::Publication(PublicationOutcome::Published)
    );
    // Answered once the publication of the empty list ended.
    let nowhere = EndpointAddr::new(endpoint_id_of(seed));
    tokio::time::timeout(
        BUDGET,
        Maintenance::submit_for_tests(&rig.maintenance.commands, nowhere),
    )
    .await
    .expect("the empty list is handled in time")
    .expect("the publisher takes the empty list");
    let control = control(&rig);
    let idle = tokio::time::timeout(BUDGET, control.resume())
        .await
        .expect("the idle resume answers in time");
    assert!(
        matches!(idle, Err(PublicationControlError::NoAddress)),
        "an idle loop with nothing published: {idle:?}"
    );
    control.pause().await.expect("paused");
    let forced = tokio::time::timeout(BUDGET, control.resume())
        .await
        .expect("the forced resume answers in time");
    assert!(
        matches!(forced, Err(PublicationControlError::NoAddress)),
        "a publication of nothing: {forced:?}"
    );
    rig.peer.assert_no_put_for(QUIET).await;
    assert!(matches!(
        events.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    teardown(rig).await;
}

#[tokio::test]
async fn resume_callers_that_gave_up_do_not_stall_the_loop() {
    let seed = 0xDA;
    let mut rig = rig(seed, PublishAddress::Plain, None).await;
    let held = hold_next_put(&mut rig).await;
    let control = control(&rig);
    let mut waiting = Vec::new();
    for _ in 0..COMMANDS {
        let mut resume = Box::pin(control.resume());
        queue(&mut resume).await;
        waiting.push(resume);
    }
    // The loop read them all: it holds as many waiters as it takes.
    tokio::time::timeout(BUDGET, async {
        while rig.maintenance.commands.capacity() < COMMANDS {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the resumes are read in time");
    let mut barrier = Box::pin(Maintenance::resolve_idle_for_tests(
        &rig.maintenance.commands,
    ));
    queue(&mut barrier).await;
    drop(waiting);
    let read = tokio::time::timeout(BUDGET, barrier)
        .await
        .expect("a further command is read");
    assert!(read);
    let now = status(&rig).await;
    assert!(
        matches!(now, PublicationStatus::Pending { .. }),
        "read while the publication is still in flight: {now:?}"
    );
    // The gave-up waiters held no slot: a superseded in-flight publication is
    // retried with the cleared inputs and never stalls the loop.
    let original = decode(seed, &held.2);
    let held_sequence = sequence_of(&held.2);
    publish_vote(&mut rig);
    grant_barrier(&rig).await;
    let expected = with_voted(&original, original[0].port())
        .into_iter()
        .map(TransportAddr::Ip)
        .collect::<Vec<_>>();
    assert!(rig.publisher.desires_for_tests(&expected));
    rig.votes_tx.send_replace(None);
    grant_barrier(&rig).await;
    let mut resume = Box::pin(control.resume());
    queue(&mut resume).await;
    grant_barrier(&rig).await;
    rig.maintenance
        .commands
        .send(MaintenanceCommand::Supersede)
        .await
        .unwrap();
    let (source, transaction, retried) =
        tokio::time::timeout(Duration::from_secs(1), hold_next_put(&mut rig))
            .await
            .unwrap();
    assert_eq!(decode(seed, &retried), original);
    let retried_sequence = sequence_of(&retried);
    assert!(retried_sequence > held_sequence);
    queue(&mut resume).await;
    rig.peer.acknowledge(source, &transaction).await;
    tokio::time::timeout(BUDGET, resume)
        .await
        .expect("the retained waiter resumes once the flight is ACKed")
        .expect("the retained waiter reports success");
    teardown(rig).await;
}
