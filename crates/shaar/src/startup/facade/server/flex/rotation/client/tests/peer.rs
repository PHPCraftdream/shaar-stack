//! Asking and accepting through a Peer against the L4b Server on loopback.

use tokio::sync::{Semaphore, mpsc};

use super::super::persist;
use super::*;
use crate::network::{
    Acceptance, Allowlist, Endpoint, Limits, MAX_SESSIONS_PER_KEY, NetworkError, Request,
};
use crate::startup::facade::PeerError;
use crate::startup::facade::server::flex::rotation::desk::acceptance_message;
use crate::{Domain, RotationConfirm, RotationFailure, RotationPhase};

fn failed(outcome: &Result<(), SdkError>, expected: RotationFailure) -> bool {
    matches!(outcome, Err(SdkError::Rotation(failure)) if *failure == expected)
}

/// A hook that counts its runs, reports each and returns once the test adds a permit.
fn gated(
    calls: Arc<AtomicUsize>,
    release: Arc<Semaphore>,
) -> (impl RotationConfirm, mpsc::UnboundedReceiver<()>) {
    let (entered, runs) = mpsc::unbounded_channel();
    let hook = move |_: PeerKey, _: RotationOffer| {
        calls.fetch_add(1, Ordering::SeqCst);
        let _ = entered.send(());
        let release = Arc::clone(&release);
        async move { release.acquire().await.is_ok() }
    };
    (hook, runs)
}

/// Sends the acceptance of `current` for the contact `me` by hand and abandons it while
/// the gated hook runs, so `old` records a move whose answer the contact never gets.
async fn lose_an_acceptance(
    old: &RunningServer,
    me: u8,
    current: &RotationOffer,
    entered: &mut mpsc::UnboundedReceiver<()>,
    release: &Semaphore,
) {
    let message = acceptance_message(current, &old.key(), &cl_key(me));
    let request = Request::Accept(Acceptance {
        rotation_id: current.rotation_id,
        new: *current.target.as_bytes(),
        signature: *cl_identity(me).sign(Domain::Control, &message).as_bytes(),
    });
    let endpoint = Endpoint::bind(
        &cl_identity(me),
        loopback(),
        Allowlist::default(),
        Limits::new(1).expect("the client limits are valid"),
    )
    .await
    .expect("the client endpoint binds");
    let dial = endpoint.dial_handle();
    let address = old.local_addr().expect("a started Server is bound");
    timeout(WAIT, async {
        tokio::select! {
            answer = persist(|| dial.control_exchange(old.key(), address, &request)) => {
                panic!("answered while the hook was held: {answer:?}")
            }
            _ = entered.recv() => {}
        }
    })
    .await
    .expect("the hook starts in time");
    release.add_permits(1);
    timeout(WAIT, endpoint.close())
        .await
        .expect("the client endpoint closes in time");
}

#[tokio::test]
async fn an_accepted_offer_moves_the_contact_and_keeps_the_open_stream() {
    const ME: u8 = 10;
    const OLD: u8 = 11;
    const TARGET: u8 = 12;
    let calls = Arc::new(AtomicUsize::new(0));
    let hook = counted(Arc::clone(&calls), true);
    let old = started(echo_server(OLD, &[ME]).rotation_confirm(hook)).await;
    let target = started(echo_server(TARGET, &[ME])).await;
    let me = peer_of(ME, OLD).await;
    let control = old.control();
    let mut stream = timeout(WAIT, me.connect(at(&old)))
        .await
        .expect("the lane opens in time")
        .expect("the lane opens")
        .into_stream();
    stream.write_all(b"before ").await.expect("written");

    let none = ask(&me, at(&old)).await.expect("the old address answers");
    assert_eq!(none, RotationNotice::NotOffered);
    let current = offer(1, TARGET);
    control
        .offer_rotation(cl_key(ME), current)
        .expect("offered");
    let rotation = offered(&me, at(&old)).await;
    assert_eq!(rotation.rotation_id(), current.rotation_id);
    assert_eq!(rotation.old(), old.key());
    assert_eq!(rotation.target(), target.key());
    assert!(rotation.not_after() > unix_now() && rotation.not_after() <= current.window_end);
    assert_eq!(calls.load(Ordering::SeqCst), 0, "asking confirms nothing");

    accept(&me, &rotation, at(&old), at(&target))
        .await
        .expect("the move is accepted");
    assert_eq!(
        control.rotation(&cl_key(ME)),
        Some((current, RotationPhase::Moved))
    );
    accept(&me, &rotation, at(&old), at(&target))
        .await
        .expect("a repeat is answered again");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "one confirmation");

    stream.write_all(b"after").await.expect("written");
    stream.shutdown().await.expect("finished");
    let mut reply = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut reply))
        .await
        .expect("the reply arrives in time")
        .expect("the stream of the lane lived through the move");
    assert_eq!(reply, b"before after");
    assert_eq!(me.lane_builds(old.key()), 1);

    drop(stream);
    stop_peer(me).await;
    stop_server(old).await;
    stop_server(target).await;
}

#[tokio::test]
async fn a_target_that_is_not_reached_or_denies_us_gets_no_acceptance_sent() {
    const ME: u8 = 20;
    const OLD: u8 = 21;
    const DENYING: u8 = 22;
    const ELSEWHERE: u8 = 23;
    let calls = Arc::new(AtomicUsize::new(0));
    let hook = counted(Arc::clone(&calls), true);
    let old = started(echo_server(OLD, &[ME]).rotation_confirm(hook)).await;
    let denying = started(echo_server(DENYING, &[OLD])).await;
    let me = peer_of(ME, OLD).await;
    let control = old.control();

    let first = offer(1, DENYING);
    control.offer_rotation(cl_key(ME), first).expect("offered");
    let rotation = offered(&me, at(&old)).await;
    let denied = accept(&me, &rotation, at(&old), at(&denying)).await;
    assert!(failed(&denied, RotationFailure::TargetDenied), "{denied:?}");
    assert_eq!(
        control.rotation(&cl_key(ME)),
        Some((first, RotationPhase::Offered))
    );

    // Another key answers where the new target should: the pinned TLS key refuses it.
    let second = offer(2, ELSEWHERE);
    control.offer_rotation(cl_key(ME), second).expect("offered");
    let rotation = offered(&me, at(&old)).await;
    let wrong = PeerTarget::direct(
        cl_key(ELSEWHERE),
        denying.local_addr().expect("a started Server is bound"),
    );
    let unreachable = accept(&me, &rotation, at(&old), wrong).await;
    assert!(
        failed(&unreachable, RotationFailure::TargetUnreachable),
        "{unreachable:?}"
    );
    let by_key = accept(
        &me,
        &rotation,
        at(&old),
        PeerTarget::by_key(cl_key(ELSEWHERE)),
    )
    .await;
    assert!(
        matches!(by_key, Err(SdkError::Peer(PeerError::NotComposed))),
        "{by_key:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0, "no acceptance arrived");
    assert_eq!(
        control.rotation(&cl_key(ME)),
        Some((second, RotationPhase::Offered))
    );

    stop_peer(me).await;
    stop_server(old).await;
    stop_server(denying).await;
}

#[tokio::test]
async fn a_refused_superseded_or_withdrawn_offer_keeps_the_old_key() {
    const ME: u8 = 30;
    const OLD: u8 = 31;
    const TARGET: u8 = 32;
    let calls = Arc::new(AtomicUsize::new(0));
    let hook = counted(Arc::clone(&calls), false);
    let old = started(echo_server(OLD, &[ME]).rotation_confirm(hook)).await;
    let target = started(echo_server(TARGET, &[ME])).await;
    let me = peer_of(ME, OLD).await;
    let control = old.control();

    control
        .offer_rotation(cl_key(ME), offer(1, TARGET))
        .expect("offered");
    let first = offered(&me, at(&old)).await;
    let refused = accept(&me, &first, at(&old), at(&target)).await;
    assert!(failed(&refused, RotationFailure::Refused), "{refused:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    control
        .offer_rotation(cl_key(ME), offer(2, TARGET))
        .expect("superseded");
    let stale = accept(&me, &first, at(&old), at(&target)).await;
    assert!(failed(&stale, RotationFailure::Stale), "{stale:?}");
    let second = offered(&me, at(&old)).await;
    assert_eq!(second.rotation_id(), [2; 16]);

    control
        .withdraw_rotation(cl_key(ME), [2; 16])
        .expect("withdrawn");
    let withdrawn = accept(&me, &second, at(&old), at(&target)).await;
    assert!(failed(&withdrawn, RotationFailure::Stale), "{withdrawn:?}");
    let none = ask(&me, at(&old)).await.expect("the old address answers");
    assert_eq!(none, RotationNotice::NotOffered);
    assert_eq!(calls.load(Ordering::SeqCst), 1, "no other confirmation");

    control.pause().await.expect("paused");
    let paused = ask(&me, at(&old)).await;
    assert!(matches!(paused, Err(SdkError::AccessDenied)), "{paused:?}");

    stop_peer(me).await;
    stop_server(old).await;
    stop_server(target).await;
}

#[tokio::test]
async fn a_lost_answer_is_repeated_without_a_second_confirmation() {
    const ME: u8 = 40;
    const OLD: u8 = 41;
    const TARGET: u8 = 42;
    let calls = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Semaphore::new(0));
    let (hook, mut entered) = gated(Arc::clone(&calls), Arc::clone(&release));
    let old = started(echo_server(OLD, &[ME]).rotation_confirm(hook)).await;
    let target = started(echo_server(TARGET, &[ME])).await;
    let me = peer_of(ME, OLD).await;
    let control = old.control();
    let current = offer(1, TARGET);
    control
        .offer_rotation(cl_key(ME), current)
        .expect("offered");
    let rotation = offered(&me, at(&old)).await;

    lose_an_acceptance(&old, ME, &current, &mut entered, &release).await;

    accept(&me, &rotation, at(&old), at(&target))
        .await
        .expect("the repeat is accepted");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "one confirmation");
    assert_eq!(
        control.rotation(&cl_key(ME)),
        Some((current, RotationPhase::Moved))
    );

    stop_peer(me).await;
    stop_server(old).await;
    stop_server(target).await;
}

#[tokio::test]
async fn a_move_whose_answer_was_lost_is_learned_again_after_the_window() {
    const ME: u8 = 90;
    const OLD: u8 = 91;
    const TARGET: u8 = 92;
    let first_calls = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Semaphore::new(0));
    let (hook, mut entered) = gated(Arc::clone(&first_calls), Arc::clone(&release));
    let old = started(echo_server(OLD, &[ME]).rotation_confirm(hook)).await;
    let target = started(echo_server(TARGET, &[ME])).await;
    let me = peer_of(ME, OLD).await;
    let current = offer(1, TARGET);
    old.control()
        .offer_rotation(cl_key(ME), current)
        .expect("offered");
    lose_an_acceptance(&old, ME, &current, &mut entered, &release).await;
    assert_eq!(
        first_calls.load(Ordering::SeqCst),
        1,
        "the move was recorded"
    );
    stop_server(old).await;

    // The restart, after the window: the record is all that is left of the offer.
    let recorded = RotationOffer {
        window_end: unix_now() - 1,
        ..current
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let restarted = echo_server(OLD, &[ME])
        .rotation_confirm(counted(Arc::clone(&calls), true))
        .restore_rotation(cl_key(ME), recorded, RotationPhase::Moved);
    let old = started(restarted).await;
    let refused = timeout(WAIT * 4, me.connect(at(&old)))
        .await
        .expect("the refused lane resolves in time");
    assert!(refused.is_err(), "the moved contact gets no data session");

    let rotation = offered(&me, at(&old)).await;
    assert_eq!(rotation.target(), target.key());
    accept(&me, &rotation, at(&old), at(&target))
        .await
        .expect("the recorded move is answered again");
    assert_eq!(calls.load(Ordering::SeqCst), 0, "no second confirmation");

    stop_peer(me).await;
    stop_server(old).await;
    stop_server(target).await;
}

#[tokio::test]
async fn a_full_data_pool_of_the_old_address_still_answers_and_accepts() {
    const ME: u8 = 50;
    const OLD: u8 = 51;
    const TARGET: u8 = 52;
    const FILLER: u8 = 53;
    /// The session slots of one facade Server.
    const SLOTS: usize = 32;
    // One key holds only its cap of them, so several keys fill the pool.
    const FILLERS: usize = SLOTS / MAX_SESSIONS_PER_KEY;
    let filler_tags: [u8; FILLERS] = std::array::from_fn(|index| FILLER + index as u8);
    let mut allowed = vec![ME];
    allowed.extend(filler_tags);
    let calls = Arc::new(AtomicUsize::new(0));
    let hook = counted(Arc::clone(&calls), true);
    let old = started(echo_server(OLD, &allowed).rotation_confirm(hook)).await;
    let target = started(echo_server(TARGET, &[ME])).await;
    let me = peer_of(ME, OLD).await;
    old.control()
        .offer_rotation(cl_key(ME), offer(1, TARGET))
        .expect("offered");

    let address = old.local_addr().expect("a started Server is bound");
    let mut fillers = Vec::with_capacity(FILLERS);
    let mut held = Vec::with_capacity(SLOTS);
    for tag in filler_tags {
        let filler = Endpoint::bind(
            &cl_identity(tag),
            loopback(),
            Allowlist::default(),
            Limits::new(MAX_SESSIONS_PER_KEY).expect("the filler limits are valid"),
        )
        .await
        .expect("the filler endpoint binds");
        for _ in 0..MAX_SESSIONS_PER_KEY {
            let session = timeout(WAIT, filler.connect(old.key(), address))
                .await
                .expect("the filler connects in time")
                .expect("a data slot is free");
            // The acknowledged stream proves that the Server admitted the session.
            let stream = timeout(WAIT, session.open_stream())
                .await
                .expect("the filler stream opens in time")
                .expect("the filler stream opens");
            held.push((session, stream));
        }
        fillers.push(filler);
    }
    assert_eq!(held.len(), SLOTS);
    let full = timeout(WAIT * 4, me.connect(at(&old)))
        .await
        .expect("the refused lane resolves in time");
    assert!(full.is_err(), "no data slot is left");

    let rotation = offered(&me, at(&old)).await;
    accept(&me, &rotation, at(&old), at(&target))
        .await
        .expect("accepted over the control channel");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    drop(held);
    for filler in fillers {
        timeout(WAIT, filler.close())
            .await
            .expect("the filler closes in time");
    }
    stop_peer(me).await;
    stop_server(old).await;
    stop_server(target).await;
}

#[tokio::test]
async fn an_offer_is_bound_to_the_keys_it_was_verified_for() {
    const ME: u8 = 70;
    const SECOND: u8 = 71;
    const OLD: u8 = 72;
    const TARGET: u8 = 73;
    const STRANGER: u8 = 74;
    let calls = Arc::new(AtomicUsize::new(0));
    let hook = counted(Arc::clone(&calls), true);
    let old = started(echo_server(OLD, &[ME, SECOND]).rotation_confirm(hook)).await;
    let target = started(echo_server(TARGET, &[ME, SECOND])).await;
    let mut me = peer_of(ME, OLD).await;
    let second = peer_of(SECOND, OLD).await;
    old.control()
        .offer_rotation(cl_key(ME), offer(1, TARGET))
        .expect("offered");
    let rotation = offered(&me, at(&old)).await;
    let old_address = old.local_addr().expect("a started Server is bound");
    let target_address = target.local_addr().expect("a started Server is bound");
    let stranger_old = PeerTarget::direct(cl_key(STRANGER), old_address);
    let stranger_target = PeerTarget::direct(cl_key(STRANGER), target_address);

    for outcome in [
        accept(&me, &rotation, stranger_old, at(&target)).await,
        accept(&me, &rotation, at(&old), stranger_target).await,
        accept(&second, &rotation, at(&old), at(&target)).await,
    ] {
        assert!(failed(&outcome, RotationFailure::OtherKeys), "{outcome:?}");
    }
    // The address does not hold the trusted key: nothing it says is read.
    let impostor = ask(&me, stranger_old).await;
    assert!(
        matches!(impostor, Err(SdkError::Network(_))),
        "{impostor:?}"
    );
    let by_key = ask(&me, PeerTarget::by_key(old.key())).await;
    assert!(
        matches!(by_key, Err(SdkError::Peer(PeerError::NotComposed))),
        "{by_key:?}"
    );
    me.request_stop();
    let stopped = ask(&me, at(&old)).await;
    assert!(matches!(stopped, Err(SdkError::Closed)), "{stopped:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    stop_peer(me).await;
    stop_peer(second).await;
    stop_server(old).await;
    stop_server(target).await;
}

/// Regression: the socket of a request once had the default timings, whatever the Peer set.
#[tokio::test]
async fn the_socket_of_a_request_has_the_timings_of_the_peer() {
    const QUICK: u8 = 80;
    const PLAIN: u8 = 81;
    const SILENT: u8 = 82;
    let silent = tokio::net::UdpSocket::bind(loopback())
        .await
        .expect("the silent socket binds");
    let address = silent.local_addr().expect("a bound socket has an address");
    let target = || PeerTarget::direct(cl_key(SILENT), address);
    let settings = crate::ConnectionSettings {
        check_interval_ms: 500,
        path_idle_ms: 1_100,
        idle_ms: 1_200,
        ..crate::ConnectionSettings::default()
    };
    let server = echo_server(QUICK, &[SILENT])
        .connection(settings)
        .build()
        .expect("the test Server builds");
    let quick = timeout(WAIT, Peer::start(server))
        .await
        .expect("the Peer starts in time")
        .expect("the Peer starts");
    let plain = peer_of(PLAIN, SILENT).await;

    // Both ask a silent address at once; the shorter idle limit gives up first.
    let outcome = tokio::select! {
        biased;
        outcome = ask(&quick, target()) => outcome,
        outcome = ask(&plain, target()) => panic!("the default timings ended first: {outcome:?}"),
    };
    assert!(
        matches!(outcome, Err(SdkError::Network(NetworkError::Deadline))),
        "{outcome:?}"
    );

    stop_peer(quick).await;
    stop_peer(plain).await;
}

/// Turns red (the process aborts) if a request runs the backend on the stack of its caller: the
/// main thread of a program has 1 MiB on Windows, and the caller here has half of that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_from_a_thread_with_a_small_stack_is_answered() {
    const ME: u8 = 240;
    const OLD: u8 = 241;
    let old = started(echo_server(OLD, &[ME])).await;
    let me = peer_of(ME, OLD).await;
    let runtime = tokio::runtime::Handle::current();
    let (peer, target) = (&me, at(&old));
    let notice = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn_scoped(scope, move || runtime.block_on(ask(peer, target)))
            .expect("the thread starts")
            .join()
            .expect("the request returns")
    });
    assert_eq!(
        notice.expect("the old address answers"),
        RotationNotice::NotOffered
    );
    stop_peer(me).await;
    stop_server(old).await;
}
