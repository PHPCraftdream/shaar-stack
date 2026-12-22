//! Publication pause/resume gate cases: the maintenance-owned pause and
//! resume commands, the withheld-at-birth start, and a failed withdraw.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::native_discovery::runtime::owner::RuntimeOwner;
use crate::startup::resources::PublicationStatus;
use crate::startup::resources::{Maintenance, PublicationControl, PublicationControlError};
use tokio::sync::{mpsc, watch};

use super::*;

/// The control handle over one rig's maintenance command route.
fn control(rig: &Rig) -> PublicationControl {
    PublicationControl::from_commands(rig.maintenance.commands.clone())
}

/// Queries the real maintenance loop's publication status.
async fn status(rig: &Rig) -> PublicationStatus {
    Maintenance::query_status(&rig.maintenance.commands)
        .await
        .expect("the maintenance loop answers its status query")
}

/// Waits until the status query reads `Published`. An acknowledgement is only
/// a UDP send that the publisher processes asynchronously, so a single query
/// right after it can still read `Pending`; the wait is bounded by `BUDGET`.
async fn published_generation(rig: &Rig) -> u64 {
    tokio::time::timeout(BUDGET, async {
        loop {
            if let PublicationStatus::Published { generation, .. } = status(rig).await {
                return generation;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the publication reaches Published within the budget")
}

/// Pauses the runtime clock, advances it by `duration`, and resumes real
/// time. Used only while the fake DHT has no pending exchange, so timers can
/// fire without racing real I/O.
async fn advance_clock(duration: Duration) {
    tokio::time::pause();
    tokio::time::advance(duration).await;
    tokio::time::resume();
}

/// Builds the same controlled rig as `rig`, but spawns the REAL maintenance
/// loop with publication withheld at birth.
async fn rig_withheld(seed: u8, publish: PublishAddress, seal: Option<AddressKey>) -> Rig {
    let peer = LoopbackPeer::bind().await;
    let bootstrap = match peer.address {
        std::net::SocketAddr::V4(address) => address,
        std::net::SocketAddr::V6(_) => panic!("IPv4 loopback bootstrap"),
    };
    let identity = Identity::from_seed([seed; 32]);
    let native = SignaledEndpoint::bind(
        &identity,
        "127.0.0.1:0".parse().expect("loopback native bind"),
        "127.0.0.1:0".parse().expect("signaling bind"),
        &[],
        Limits::default(),
    )
    .await
    .expect("native endpoint for the endpoint watcher");
    let owner = RuntimeOwner::start_mirrored(
        identity,
        "127.0.0.1:0".parse().expect("Mainline bind"),
        &[bootstrap],
        seal,
        &[],
        None,
    )
    .await
    .expect("owned runtime owner");
    let (votes_tx, votes) = watch::channel(None);
    let (line_tx, queued_lines) = mpsc::channel(1);
    let queue_events = std::sync::Arc::new(AtomicUsize::new(0));
    let events = std::sync::Arc::clone(&queue_events);
    install_sink(Some(SinkHandle::new(move |line: &str| {
        if line.contains("record publication queued") {
            events.fetch_add(1, Ordering::Relaxed);
            let _ = line_tx.try_send(line.to_owned());
        }
    })));
    let maintenance = Maintenance::spawn_controlled_for_tests(
        owner,
        native.native_addr_watcher(),
        publish,
        votes,
        true,
    );
    install_sink(None);
    Rig {
        peer,
        maintenance,
        votes_tx,
        queued_lines,
        queue_events,
        native,
    }
}

/// Resumes publication while concurrently capturing and acknowledging the
/// fresh PUT the resume publishes.
async fn resume_and_acknowledge(rig: &mut Rig, seed: u8) -> (Vec<SocketAddr>, u64) {
    let control = control(rig);
    let resumed = control.resume();
    let capture = async {
        let (source, transaction, signed, _item) =
            tokio::time::timeout(BUDGET, rig.peer.capture_put_record())
                .await
                .expect("the resume PUT arrives within the budget");
        rig.peer.acknowledge(source, &transaction).await;
        (decode(seed, &signed), sequence_of(&signed))
    };
    let (resumed, captured) = tokio::join!(resumed, capture);
    resumed.expect("resume completes after its PUT is acknowledged");
    captured
}

/// 4: pause withdraws the record; a long clock advance publishes nothing;
/// resume publishes the CURRENT inputs with a strictly newer sequence.
#[tokio::test]
async fn pause_withdraws_holds_and_resume_publishes_the_current_address_list() {
    let seed = 0xD1;
    let mut rig = rig(seed, PublishAddress::Plain, None).await;
    let (base, first_sequence) = acknowledge_next_put(&mut rig, seed).await;
    assert_eq!(base.len(), 1, "one loopback endpoint candidate");
    published_generation(&rig).await;
    let control = control(&rig);
    control
        .pause()
        .await
        .expect("pause completes after the withdraw");
    let paused = status(&rig).await;
    assert!(
        matches!(paused, PublicationStatus::Unavailable { .. }),
        "pause resolves only after the withdraw left the record Unavailable: {paused:?}"
    );
    advance_clock(Duration::from_secs(200)).await;
    rig.peer.assert_no_put_for(QUIET).await;
    // Change the voted public address while withheld.
    let vote: IpAddr = VOTE.parse().expect("vote address");
    rig.votes_tx.send_replace(Some(vote));
    assert!(
        Maintenance::resolve_idle_for_tests(&rig.maintenance.commands).await,
        "the maintenance loop processed the paused vote update"
    );
    rig.peer.assert_no_put_for(QUIET).await;
    let (record, resume_sequence) = resume_and_acknowledge(&mut rig, seed).await;
    let internal = base.first().expect("the base has a candidate").port();
    assert_eq!(
        record,
        with_voted(&base, internal),
        "resume publishes the current voted list"
    );
    assert!(
        resume_sequence > first_sequence,
        "resume signs a strictly newer sequence: {resume_sequence} <= {first_sequence}"
    );
    published_generation(&rig).await;
    teardown(rig).await;
}

/// 5: pause while a PUT is held unacknowledged revokes it; resume publishes a
/// fresh record newer than the held flight, not the stale queued snapshot.
#[tokio::test]
async fn pause_during_a_held_put_revokes_it_and_resume_publishes_a_newer_record() {
    let seed = 0xD2;
    let mut rig = rig(seed, PublishAddress::Plain, None).await;
    let (base, _) = acknowledge_next_put(&mut rig, seed).await;
    let internal = base.first().expect("the base has a candidate").port();
    let first_vote: IpAddr = VOTE.parse().expect("first vote");
    rig.votes_tx.send_replace(Some(first_vote));
    let (_source, _transaction, held_signed) = hold_next_put(&mut rig).await;
    let held_sequence = sequence_of(&held_signed);
    assert_eq!(
        decode(seed, &held_signed),
        with_voted(&base, internal),
        "the held flight publishes the first voted list"
    );
    // A second input change queues behind the held flight.
    let second_vote: IpAddr = "203.0.113.10".parse().expect("second vote");
    rig.votes_tx.send_replace(Some(second_vote));
    assert!(
        Maintenance::resolve_idle_for_tests(&rig.maintenance.commands).await,
        "the maintenance loop processed the queued input"
    );
    let control = control(&rig);
    control
        .pause()
        .await
        .expect("pause completes after the held flight is revoked");
    let paused = status(&rig).await;
    assert!(
        matches!(paused, PublicationStatus::Unavailable { .. }),
        "no Published success is reported for the revoked flight: {paused:?}"
    );
    let (record, resume_sequence) = resume_and_acknowledge(&mut rig, seed).await;
    let mut expected = base.clone();
    expected.push(SocketAddr::new(second_vote, internal));
    assert_eq!(
        record, expected,
        "resume publishes the current input, not the stale queued snapshot"
    );
    assert!(
        resume_sequence > held_sequence,
        "resume signs strictly newer than the held flight: {resume_sequence} <= {held_sequence}"
    );
    published_generation(&rig).await;
    teardown(rig).await;
}

/// 6: withheld at birth sends no PUT across a long clock advance; the first
/// resume publishes.
#[tokio::test]
async fn withheld_at_birth_publishes_nothing_until_the_first_resume() {
    let seed = 0xD3;
    let mut rig = rig_withheld(seed, PublishAddress::Plain, None).await;
    assert!(
        Maintenance::resolve_idle_for_tests(&rig.maintenance.commands).await,
        "the withheld maintenance loop is running"
    );
    let at_birth = status(&rig).await;
    assert!(
        !matches!(at_birth, PublicationStatus::Published { .. }),
        "withheld at birth is never Published: {at_birth:?}"
    );
    advance_clock(Duration::from_secs(200)).await;
    rig.peer.assert_no_put_for(QUIET).await;
    let (record, _) = resume_and_acknowledge(&mut rig, seed).await;
    assert_eq!(
        record.len(),
        1,
        "the first resume publishes the one candidate"
    );
    published_generation(&rig).await;
    teardown(rig).await;
}

/// 7a: two concurrent pauses coalesce onto one withdraw (one generation
/// revocation); two concurrent resumes coalesce onto one fresh PUT.
#[tokio::test]
async fn concurrent_pauses_produce_one_withdraw_and_concurrent_resumes_one_put() {
    let seed = 0xD4;
    let mut rig = rig(seed, PublishAddress::Plain, None).await;
    let (base, first_sequence) = acknowledge_next_put(&mut rig, seed).await;
    let generation = published_generation(&rig).await;
    let control = control(&rig);
    let (first, second) = tokio::join!(control.pause(), control.pause());
    first.expect("the first pause resolves");
    second.expect("the second pause resolves");
    let unavailable = status(&rig).await;
    match unavailable {
        PublicationStatus::Unavailable { generation: after } => assert_eq!(
            after,
            generation + 1,
            "two pauses performed exactly one withdraw"
        ),
        other => panic!("the paused publication is Unavailable: {other:?}"),
    }
    let ((_source, _transaction, signed, _item), ()) = tokio::join!(
        async {
            let (source, transaction, signed, _item) =
                tokio::time::timeout(BUDGET, rig.peer.capture_put_record())
                    .await
                    .expect("the resumed PUT arrives within the budget");
            rig.peer.acknowledge(source, &transaction).await;
            (source, transaction, signed, _item)
        },
        async {
            let (first, second) = tokio::join!(control.resume(), control.resume());
            first.expect("the first resume resolves");
            second.expect("the second resume resolves");
        }
    );
    let record = decode(seed, &signed);
    assert_eq!(record, base, "the resumed record carries the one candidate");
    assert!(
        sequence_of(&signed) > first_sequence,
        "the resumed PUT is signed newer than the first PUT"
    );
    rig.peer.assert_no_put_for(QUIET).await;
    published_generation(&rig).await;
    teardown(rig).await;
}

/// 7a2: a pause after a resume withdraws the resumed record again; a stale
/// "already withdrawn" flag must not answer it without a second withdraw.
#[tokio::test]
async fn a_pause_after_a_resume_withdraws_the_resumed_record_again() {
    let seed = 0xD7;
    let mut rig = rig(seed, PublishAddress::Plain, None).await;
    acknowledge_next_put(&mut rig, seed).await;
    published_generation(&rig).await;
    let control = control(&rig);
    control.pause().await.expect("the first pause completes");
    resume_and_acknowledge(&mut rig, seed).await;
    let resumed = published_generation(&rig).await;
    control
        .pause()
        .await
        .expect("the second pause completes after its own withdraw");
    match status(&rig).await {
        PublicationStatus::Unavailable { generation } => assert_eq!(
            generation,
            resumed + 1,
            "the second pause revoked the resumed generation"
        ),
        other => panic!("the second pause leaves the record Unavailable: {other:?}"),
    }
    advance_clock(Duration::from_secs(200)).await;
    rig.peer.assert_no_put_for(QUIET).await;
    teardown(rig).await;
}

/// 7c: a resume of a loop that is not withheld answers only once the
/// publication in flight succeeded.
#[tokio::test]
async fn a_resume_waits_for_the_publication_in_flight() {
    let seed = 0xD8;
    let mut rig = rig(seed, PublishAddress::Plain, None).await;
    let (source, transaction, _signed) = hold_next_put(&mut rig).await;
    let control = control(&rig);
    let mut resume = Box::pin(control.resume());
    tokio::select! {
        biased;
        result = &mut resume => panic!("answered before the loop saw it: {result:?}"),
        () = std::future::ready(()) => {}
    }
    assert!(Maintenance::resolve_idle_for_tests(&rig.maintenance.commands).await);
    tokio::select! {
        biased;
        result = &mut resume => panic!("answered with no published record: {result:?}"),
        () = std::future::ready(()) => {}
    }
    rig.peer.acknowledge(source, &transaction).await;
    tokio::time::timeout(BUDGET, resume)
        .await
        .expect("the resume resolves within the budget")
        .expect("the publication in flight succeeded");
    // Idle and published: answered without another publication.
    control
        .resume()
        .await
        .expect("an idle loop answers at once");
    rig.peer.assert_no_put_for(QUIET).await;
    teardown(rig).await;
}

/// 7b: dropping a pause future after its command was sent does not cancel
/// the maintenance-owned withdraw.
#[tokio::test]
async fn a_dropped_pause_future_still_completes_the_withdraw() {
    let seed = 0xD5;
    let mut rig = rig(seed, PublishAddress::Plain, None).await;
    let (_base, _) = acknowledge_next_put(&mut rig, seed).await;
    let generation = published_generation(&rig).await;
    let control = control(&rig);
    {
        let mut pause = Box::pin(control.pause());
        tokio::select! {
            biased;
            result = &mut pause => panic!("the withdraw cannot finish in one poll: {result:?}"),
            () = std::future::ready(()) => {}
        }
    }
    let deadline = tokio::time::Instant::now() + BUDGET;
    let withdrawn = loop {
        match status(&rig).await {
            PublicationStatus::Unavailable { generation: after } if after == generation + 1 => {
                break after;
            }
            _ => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the withdraw did not complete within the budget"
                );
                tokio::task::yield_now().await;
            }
        }
    };
    assert_eq!(
        withdrawn,
        generation + 1,
        "the dropped pause's withdraw completed"
    );
    rig.peer.assert_no_put_for(QUIET).await;
    teardown(rig).await;
}

/// 8: a withdraw against a closed owner returns the typed error and the loop
/// stays withheld, so a later resume still tries to publish and fails typed.
#[tokio::test]
async fn a_withdraw_against_a_closed_owner_is_typed_and_the_loop_stays_withheld() {
    let peer = LoopbackPeer::bind().await;
    let bootstrap = match peer.address {
        std::net::SocketAddr::V4(address) => address,
        std::net::SocketAddr::V6(_) => panic!("IPv4 loopback bootstrap"),
    };
    let identity = Identity::from_seed([0xD6; 32]);
    let native = SignaledEndpoint::bind(
        &identity,
        "127.0.0.1:0".parse().expect("loopback native bind"),
        "127.0.0.1:0".parse().expect("signaling bind"),
        &[],
        Limits::default(),
    )
    .await
    .expect("native endpoint for the endpoint watcher");
    let mut owner = RuntimeOwner::start_mirrored(
        identity,
        "127.0.0.1:0".parse().expect("Mainline bind"),
        &[bootstrap],
        None,
        &[],
        None,
    )
    .await
    .expect("owned runtime owner");
    owner.close().await.expect("the mainline owner closes");
    let mut maintenance = Maintenance::spawn(
        owner,
        native.native_addr_watcher(),
        PublishAddress::Plain,
        false,
    );
    let control = PublicationControl::from_commands(maintenance.commands.clone());
    let error = control
        .pause()
        .await
        .expect_err("the terminal owner refuses the withdraw");
    assert!(
        matches!(error, PublicationControlError::Closed),
        "the terminal owner answers the typed Closed error: {error:?}"
    );
    // The loop stayed withheld: resume still attempts to publish and reports
    // the owner failure instead of succeeding immediately like an open idle loop.
    let error = control
        .resume()
        .await
        .expect_err("the withheld resume publish fails");
    assert!(
        matches!(error, PublicationControlError::Closed),
        "the withheld resume reports the closed owner: {error:?}"
    );
    // Regression: nothing is withheld any more and nothing was published, so a
    // repeated resume publishes again instead of answering Ok.
    let error = control
        .resume()
        .await
        .expect_err("the repeated resume after a failed publish fails too");
    assert!(
        matches!(error, PublicationControlError::Closed),
        "the repeated resume reports the closed owner: {error:?}"
    );
    maintenance.signal_stop();
    assert!(
        maintenance.wait_watcher_stopped().await,
        "the maintenance loop stopped truthfully"
    );
    if let Some(MaintenanceJoin::Exit(exit)) = maintenance.join_task().await {
        let mut owner = exit.owner;
        owner
            .close()
            .await
            .expect("the closed owner closes cleanly");
    }
    native.close().await.expect("native endpoint closes");
}

mod overlap_tests;
mod waiter_tests;
