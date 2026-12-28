//! Overlapping pause and resume cases: a resume overtaking a pending withdraw,
//! and a resume superseded by a later pause at each of the two emission sites.

use super::super::*;
use super::*;

/// A unique multi-byte identity seed for the overlap fixtures.
fn overlap_seed(tag: u8) -> [u8; 32] {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"l2tO");
    seed[4] = tag;
    seed
}

/// Decodes a captured signed record, asserting it was signed by `seed`.
fn decode_for(seed: [u8; 32], signed: &iroh_dns::pkarr::SignedPacket) -> Vec<SocketAddr> {
    let record = iroh_dns::endpoint_info::EndpointInfo::from_pkarr_signed_packet(signed)
        .expect("captured signed record decodes");
    let expected = Identity::from_seed(seed);
    let key = iroh_base::EndpointId::from_bytes(&expected.public_key_bytes())
        .expect("identity key is an EndpointId");
    assert_eq!(record.endpoint_id, key, "signer identity");
    record.ip_addrs().copied().collect()
}

/// Captures the next real PUT, ACKs it, and returns the decoded confirmation.
async fn acknowledge_overlap_put(rig: &mut Rig, seed: [u8; 32]) -> (Vec<SocketAddr>, u64) {
    let (source, transaction, signed, _item) =
        tokio::time::timeout(BUDGET, rig.peer.capture_put_record_after(rig.held))
            .await
            .expect("the PUT arrived within the bounded window");
    rig.peer.acknowledge(source, &transaction).await;
    (decode_for(seed, &signed), sequence_of(&signed))
}

/// Reads the maintenance loop's publication status within the budget.
async fn settled_status(rig: &Rig) -> PublicationStatus {
    tokio::time::timeout(BUDGET, status(rig))
        .await
        .expect("the status query answers within the budget")
}

/// Polls one control request once so its command is queued; it stays pending.
async fn queue_request<F: std::future::Future>(future: &mut std::pin::Pin<Box<F>>) {
    std::future::poll_fn(|cx| {
        assert!(
            std::future::Future::poll(future.as_mut(), cx).is_pending(),
            "the queued request cannot complete before its reply"
        );
        std::task::Poll::Ready(())
    })
    .await;
}

/// The controlled rig of `rig`, also returning the retained owner's publication
/// observer whose cleanup hold keeps a withdraw reply pending.
async fn rig_with_observer(
    seed: [u8; 32],
    publish: PublishAddress,
    seal: Option<AddressKey>,
) -> (Rig, n0_mainline::Observer) {
    let peer = LoopbackPeer::bind().await;
    let bootstrap = match peer.address {
        std::net::SocketAddr::V4(address) => address,
        std::net::SocketAddr::V6(_) => panic!("IPv4 loopback bootstrap"),
    };
    let identity = Identity::from_seed(seed);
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
        Default::default(),
        None,
    )
    .await
    .expect("owned runtime owner");
    let publisher = owner.publication_handle();
    let observer = owner
        .dht_handle()
        .expect("owned mainline DHT handle")
        .publication_observer();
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
        false,
    );
    install_sink(None);
    (
        Rig {
            peer,
            maintenance,
            votes_tx,
            queued_lines,
            queue_events,
            native,
            publisher,
            held: 0,
        },
        observer,
    )
}

/// A resume arriving while a pause's withdraw is still pending clears
/// `withheld`; the released withdraw must not then mark the loop as already
/// withdrawn, or the next pause answers `Ok` without withdrawing. Without the
/// `withheld` guard in the `Withdrawn` arm the stale flag made the second pause
/// leave the resumed record Published instead of Unavailable.
#[tokio::test]
async fn a_pause_after_an_overlapping_resume_withdraws_the_resumed_record() {
    let seed = overlap_seed(0xE1);
    let (mut rig, observer) = rig_with_observer(seed, PublishAddress::Plain, None).await;
    let (base, _) = acknowledge_overlap_put(&mut rig, seed).await;
    let internal = base.first().expect("the base has a candidate").port();
    published_generation(&rig).await;
    publish_vote(&mut rig);
    let (_source, _transaction, held_signed) = hold_next_put(&mut rig).await;
    let held_sequence = sequence_of(&held_signed);
    let hold = observer.hold_cleanup().expect("hold actual PUT cleanup");
    let control = control(&rig);
    let mut first_pause = Box::pin(control.pause());
    tokio::time::timeout(BUDGET, async {
        tokio::select! {
            biased;
            result = &mut first_pause => {
                panic!("the pause resolved before the held cleanup: {result:?}")
            }
            _ = observer.wait_cleanup_held() => {}
        }
    })
    .await
    .expect("the withdraw reached the held cleanup within the budget");
    let mut resume = Box::pin(control.resume());
    queue_request(&mut resume).await;
    assert!(
        tokio::time::timeout(
            BUDGET,
            Maintenance::resolve_idle_for_tests(&rig.maintenance.commands)
        )
        .await
        .expect("the idle barrier answers within the budget"),
        "the loop processed the overlapping resume while the withdraw is pending"
    );
    hold.release();
    let first_pause = tokio::time::timeout(BUDGET, first_pause)
        .await
        .expect("the first pause resolves within the budget");
    first_pause.expect("the first pause resolves after the released withdraw");
    let (source, transaction, resumed_signed, _item) =
        tokio::time::timeout(BUDGET, rig.peer.capture_put_record_after(rig.held))
            .await
            .expect("the resumed PUT arrives within the budget");
    tokio::time::timeout(BUDGET, rig.peer.acknowledge(source, &transaction))
        .await
        .expect("the acknowledgement sends within the budget");
    let resumed = tokio::time::timeout(BUDGET, resume)
        .await
        .expect("the resume resolves within the budget");
    resumed.expect("the resume publishes and acknowledges its record");
    assert_eq!(
        decode_for(seed, &resumed_signed),
        with_voted(&base, internal),
        "the resume publishes the current voted list"
    );
    assert!(
        sequence_of(&resumed_signed) > held_sequence,
        "the resumed record is signed newer than the revoked held PUT"
    );
    let resumed_generation = published_generation(&rig).await;
    let paused = tokio::time::timeout(BUDGET, control.pause())
        .await
        .expect("the second pause resolves within the budget");
    paused.expect("the second pause owns a real withdraw");
    match settled_status(&rig).await {
        PublicationStatus::Unavailable { generation } => assert_eq!(
            generation,
            resumed_generation + 1,
            "the second pause revoked the resumed generation exactly once"
        ),
        other => panic!("the second pause leaves the record Unavailable: {other:?}"),
    }
    advance_clock(Duration::from_secs(200)).await;
    rig.peer.assert_no_put_for(QUIET).await;
    teardown(rig).await;
}

/// Emits `Superseded` at the `Published` arm: the resume's PUT is held, then a
/// later pause withdraws it; the revoked publish completes while withheld, so
/// the Published event supersedes the waiting resume and the state stays withheld.
#[tokio::test]
async fn a_pause_overtaking_a_held_resume_supersedes_it_at_the_published_arm() {
    let seed = overlap_seed(0xE2);
    let (mut rig, _observer) = rig_with_observer(seed, PublishAddress::Plain, None).await;
    acknowledge_overlap_put(&mut rig, seed).await;
    published_generation(&rig).await;
    let control = control(&rig);
    let first = tokio::time::timeout(BUDGET, control.pause())
        .await
        .expect("the first pause resolves within the budget");
    first.expect("the first pause withdraws");
    let mut resume = Box::pin(control.resume());
    let (_source, _transaction, _signed, _item) = tokio::time::timeout(BUDGET, async {
        tokio::select! {
            biased;
            result = &mut resume => {
                panic!("the resume resolved before its PUT was held: {result:?}")
            }
            held = rig.peer.capture_put_record_after(rig.held) => held,
        }
    })
    .await
    .expect("the resumed PUT arrives within the budget");
    let pending_generation = match settled_status(&rig).await {
        PublicationStatus::Pending { generation } => generation,
        other => panic!("the held resume PUT is in flight and Pending: {other:?}"),
    };
    let (paused, resumed) =
        tokio::time::timeout(BUDGET, async { tokio::join!(control.pause(), &mut resume) })
            .await
            .expect("the overtaking pause resolves within the budget");
    paused.expect("the later pause withdraws");
    assert!(
        matches!(resumed, Err(PublicationControlError::Superseded)),
        "the revoked publish supersedes the waiting resume: {resumed:?}"
    );
    match settled_status(&rig).await {
        PublicationStatus::Unavailable { generation } => assert_eq!(
            generation,
            pending_generation + 1,
            "the later pause revoked the held generation exactly once"
        ),
        other => panic!("the later pause leaves the record Unavailable: {other:?}"),
    }
    let repeated = tokio::time::timeout(BUDGET, control.pause())
        .await
        .expect("the repeated pause resolves within the budget");
    repeated.expect("the withheld loop answers a repeated pause Ok");
    match settled_status(&rig).await {
        PublicationStatus::Unavailable { generation } => assert_eq!(
            generation,
            pending_generation + 1,
            "the already withdrawn loop does not withdraw again"
        ),
        other => panic!("the withheld loop keeps the record Unavailable: {other:?}"),
    }
    rig.peer.assert_no_put_for(QUIET).await;
    teardown(rig).await;
}

/// Emits `Superseded` at the `Withdrawn` arm: a resume arrives while a pause's
/// withdraw is still pending (cleanup held), a second pause re-withholds before
/// the release, and the released withdraw finds `withheld` true and supersedes
/// the waiting resume.
#[tokio::test]
async fn a_second_pause_during_a_pending_withdraw_supersedes_the_resume_at_withdrawn() {
    let seed = overlap_seed(0xE3);
    let (mut rig, observer) = rig_with_observer(seed, PublishAddress::Plain, None).await;
    acknowledge_overlap_put(&mut rig, seed).await;
    published_generation(&rig).await;
    publish_vote(&mut rig);
    let _held = hold_next_put(&mut rig).await;
    let pending_generation = match settled_status(&rig).await {
        PublicationStatus::Pending { generation } => generation,
        other => panic!("the held vote PUT is in flight and Pending: {other:?}"),
    };
    let hold = observer.hold_cleanup().expect("hold actual PUT cleanup");
    let control = control(&rig);
    let mut first_pause = Box::pin(control.pause());
    tokio::time::timeout(BUDGET, async {
        tokio::select! {
            biased;
            result = &mut first_pause => {
                panic!("the first pause resolved before the held cleanup: {result:?}")
            }
            _ = observer.wait_cleanup_held() => {}
        }
    })
    .await
    .expect("the withdraw reached the held cleanup within the budget");
    let mut resume = Box::pin(control.resume());
    queue_request(&mut resume).await;
    let mut second_pause = Box::pin(control.pause());
    queue_request(&mut second_pause).await;
    assert!(
        tokio::time::timeout(
            BUDGET,
            Maintenance::resolve_idle_for_tests(&rig.maintenance.commands)
        )
        .await
        .expect("the idle barrier answers within the budget"),
        "the loop processed the overlapping resume and the second pause"
    );
    hold.release();
    let first = tokio::time::timeout(BUDGET, first_pause)
        .await
        .expect("the first pause resolves within the budget");
    first.expect("the first pause resolves after the released withdraw");
    let second = tokio::time::timeout(BUDGET, second_pause)
        .await
        .expect("the second pause resolves within the budget");
    second.expect("the second pause coalesces onto the released withdraw");
    let resumed = tokio::time::timeout(BUDGET, resume)
        .await
        .expect("the resume resolves within the budget");
    assert!(
        matches!(resumed, Err(PublicationControlError::Superseded)),
        "the released withdraw supersedes the overtaken resume: {resumed:?}"
    );
    match settled_status(&rig).await {
        PublicationStatus::Unavailable { generation } => assert_eq!(
            generation,
            pending_generation + 1,
            "the released withdraw revoked the held generation exactly once"
        ),
        other => panic!("the withheld loop leaves the record Unavailable: {other:?}"),
    }
    let repeated = tokio::time::timeout(BUDGET, control.pause())
        .await
        .expect("the repeated pause resolves within the budget");
    repeated.expect("the already withdrawn withheld loop answers a repeated pause Ok");
    match settled_status(&rig).await {
        PublicationStatus::Unavailable { generation } => assert_eq!(
            generation,
            pending_generation + 1,
            "the withheld loop does not withdraw again"
        ),
        other => panic!("the withheld loop keeps the record Unavailable: {other:?}"),
    }
    rig.peer.assert_no_put_for(QUIET).await;
    teardown(rig).await;
}
