//! Boundary cases for the single private Server ingress, exercised through both
//! configured service shapes.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::identity::Identity;
use crate::network::{
    AdmissionSlots, Allowlist, Handover, HitDirection, HitSink, Limits, MAX_SESSIONS_PER_KEY,
    NetworkError, Origin, Session,
};
use crate::path::PathKind;
use crate::startup::role::server::dispatch::ingress::Ingress;
use crate::startup::role::server::dispatch::{
    AdmissionGate, Dispatcher, Rejection, ServicePlan, admit_or_reject,
};
use crate::startup::role::server_close::{spawn_session, spawn_session_forced_path_loss_for_tests};

use super::helpers::{
    WAIT, bound, bound_shared, dialed, dialed_shared, dispatch_one, echo_target, key_of, marked,
    pong_handler, session_exchange, udp_socket, wait_until,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Target,
    Handler,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ingress_rejects_each_single_defect_for_both_service_shapes() {
    timeout(
        Duration::from_secs(90),
        ingress_rejects_single_defects(Shape::Target),
    )
    .await
    .expect("the target-shape case finishes in time");
    timeout(
        Duration::from_secs(90),
        ingress_rejects_single_defects(Shape::Handler),
    )
    .await
    .expect("the handler-shape case finishes in time");
}

async fn ingress_rejects_single_defects(shape: Shape) {
    let server = marked(0x01);
    let stranger = marked(0x02);
    let allowed = marked(0x03);
    let extra = marked(0x04);
    let server_key = key_of(&server);
    let foreign_key = key_of(&stranger);
    let allowed_key = key_of(&allowed);
    let extra_key = key_of(&extra);
    let limits = Limits::new(8).expect("limits build");

    let mut own = bound(&server, &[allowed_key, extra_key], limits).await;
    let own_slots = own.admission_slots();
    let mut foreign_local =
        bound_shared(&stranger, &[allowed_key], limits, own_slots.clone()).await;
    let mut foreign_pool = bound(&server, &[allowed_key], limits).await;
    let allowed_dialer = bound(&allowed, &[server_key, foreign_key], limits).await;
    let extra_dialer = bound(&extra, &[server_key], limits).await;

    let calls = Arc::new(AtomicUsize::new(0));
    let (target, accepted) = echo_target().await;
    let plan = match shape {
        Shape::Target => ServicePlan::of_target(target),
        Shape::Handler => ServicePlan::of_handler(pong_handler(Arc::clone(&calls))),
    };
    let slots = own.admission_slots();
    let dispatcher = Dispatcher::new(
        &server,
        &slots,
        &Allowlist::new(&[allowed_key]).expect("allowlist builds"),
        plan,
        None,
    );

    let (peer, session) = dialed_shared(&mut foreign_local, &allowed_dialer, foreign_key).await;
    assert_eq!(session.peer_id(), allowed_key, "the peer is allowlisted");
    refuse_at_ingress(
        &dispatcher,
        peer,
        session,
        "foreign local key with allowed peer and shared pool",
    )
    .await;

    let (peer, session) = dialed(&mut foreign_pool, &allowed_dialer, server_key).await;
    assert_eq!(session.peer_id(), allowed_key, "the peer is allowlisted");
    refuse_at_ingress(
        &dispatcher,
        peer,
        session,
        "foreign pool with correct local key and allowed peer",
    )
    .await;

    let (peer, session) = dialed(&mut own, &extra_dialer, server_key).await;
    assert_eq!(session.peer_id(), extra_key, "the peer is not allowlisted");
    refuse_at_ingress(
        &dispatcher,
        peer,
        session,
        "peer outside the allowlist with correct provenance",
    )
    .await;

    assert_eq!(calls.load(Ordering::SeqCst), 0, "no handler entry ran");
    assert_eq!(accepted.load(Ordering::SeqCst), 0, "no target accept ran");

    let (mut allowed_peer, session) = dialed(&mut own, &allowed_dialer, server_key).await;
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut serving = JoinSet::new();
    dispatch_one(&mut serving, &dispatcher, session, stop_rx.clone());
    let reply = session_exchange(&mut allowed_peer, b"ok").await;
    match shape {
        Shape::Target => assert_eq!(reply.expect("the target exchange"), b"ok"),
        Shape::Handler => assert_eq!(reply.expect("the handler exchange"), b"pong:ok"),
    }
    let _ = stop_tx.send(true);
    let joined = timeout(WAIT, serving.join_next())
        .await
        .expect("the session worker joins in time")
        .expect("one session task was dispatched");
    let report = joined.expect("the session worker did not fail");
    let report = report.expect("the session ended without a forward error");
    // The stop may cancel a worker that has already answered; the exact reply above proves the
    // stream was served, and no stream may have failed.
    assert_eq!(
        report.completed + report.cancelled,
        1,
        "the allowed session served exactly one stream: {report:?}"
    );
    assert_eq!(report.failed, 0, "no stream failed: {report:?}");
    match shape {
        Shape::Target => {
            assert_eq!(accepted.load(Ordering::SeqCst), 1, "one target accept");
            assert_eq!(calls.load(Ordering::SeqCst), 0, "no handler entry");
        }
        Shape::Handler => {
            assert_eq!(calls.load(Ordering::SeqCst), 1, "one handler entry");
            assert_eq!(accepted.load(Ordering::SeqCst), 0, "no target accept");
        }
    }
}

async fn refuse_at_ingress(
    dispatcher: &Dispatcher,
    mut peer: crate::network::Session,
    session: crate::network::Session,
    defect: &str,
) {
    let admitted = admit_or_reject(dispatcher, session);
    assert!(admitted.is_none(), "the ingress refuses {defect}");
    let closed = timeout(WAIT, peer.closed())
        .await
        .expect("the peer observes the terminal close in time");
    assert!(
        matches!(closed, NetworkError::Closed | NetworkError::AccessDenied),
        "the peer session ends terminally, not served: {closed:?}"
    );
    let opened = session_exchange(&mut peer, b"no").await;
    assert!(opened.is_err(), "a refused peer connection is not served");
}

/// A real endpoint cannot dial its own key, so the own-key refusal is exercised on the
/// decision itself: the Server's own key is refused even when the allowlist holds it.
#[test]
fn ingress_rejects_the_servers_own_key_even_when_it_is_allowlisted() {
    let server = marked(0x05);
    let client = marked(0x06);
    let (server_key, client_key) = (key_of(&server), key_of(&client));
    let slots = crate::network::AdmissionSlots::of(4);
    let allowlist = Allowlist::new(&[server_key, client_key]).expect("allowlist builds");
    let ingress = Ingress::new(&server, &slots, &allowlist);
    let origin = || Some(Origin::new(server_key, &slots));
    assert_eq!(
        ingress.decision(origin(), server_key),
        Err(Rejection::LocalKey),
        "the own key is refused although it is allowlisted"
    );
    assert_eq!(
        ingress.decision(origin(), client_key),
        Ok(()),
        "an allowed client with the same provenance passes"
    );
}

#[test]
fn a_closed_gate_refuses_an_allowed_peer_after_the_allowlist_check_and_reopens() {
    let server = marked(0x07);
    let client = marked(0x08);
    let stranger = marked(0x09);
    let (server_key, client_key, stranger_key) =
        (key_of(&server), key_of(&client), key_of(&stranger));
    let slots = crate::network::AdmissionSlots::of(4);
    let allowlist = Allowlist::new(&[client_key]).expect("allowlist builds");
    let gate = AdmissionGate::closed();
    let ingress = Ingress::new(&server, &slots, &allowlist).with_gate(gate.clone());
    let origin = || Some(Origin::new(server_key, &slots));
    assert_eq!(
        ingress.decision(origin(), client_key),
        Err(Rejection::Paused),
        "the closed gate refuses an allowed peer after provenance and allowlist"
    );
    assert_eq!(
        ingress.decision(origin(), stranger_key),
        Err(Rejection::NotAllowlisted),
        "the allowlist check stays ahead of the gate"
    );
    assert_eq!(
        ingress.decision(None, client_key),
        Err(Rejection::NoProvenance),
        "the provenance check stays ahead of the gate"
    );
    gate.open();
    assert_eq!(
        ingress.decision(origin(), client_key),
        Ok(()),
        "reopening the gate admits the allowed peer again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_closed_gate_refuses_new_sessions_with_access_denied_and_keeps_a_live_one() {
    let server = marked(0x0C);
    let client = marked(0x0D);
    let (server_key, client_key) = (key_of(&server), key_of(&client));
    let limits = Limits::new(4).expect("limits build");
    let mut server_endpoint = bound(&server, &[client_key], limits).await;
    let client_endpoint = bound(&client, &[server_key], limits).await;
    let slots = server_endpoint.admission_slots();
    let gate = AdmissionGate::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let plan = ServicePlan::of_handler(pong_handler(Arc::clone(&calls)));
    let dispatcher = Dispatcher::new(
        &server,
        &slots,
        &Allowlist::new(&[client_key]).expect("allowlist builds"),
        plan,
        None,
    )
    .with_gate(gate.clone());
    let (mut live_client, live_server) =
        dialed(&mut server_endpoint, &client_endpoint, server_key).await;
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut serving = JoinSet::new();
    dispatch_one(&mut serving, &dispatcher, live_server, stop_rx.clone());
    assert_eq!(
        session_exchange(&mut live_client, b"live")
            .await
            .expect("served"),
        b"pong:live"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    gate.close();
    // The already admitted session keeps serving on its own task.
    assert_eq!(
        session_exchange(&mut live_client, b"still")
            .await
            .expect("served while paused"),
        b"pong:still"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    // A fresh allowed session is refused at the ingress with the same code an
    // unknown key gets at the endpoint.
    let (refused_client, refused_server) =
        dialed(&mut server_endpoint, &client_endpoint, server_key).await;
    assert!(
        admit_or_reject(&dispatcher, refused_server).is_none(),
        "the closed gate refuses the new session"
    );
    let closed = timeout(WAIT, refused_client.closed())
        .await
        .expect("the refused peer observes the close in time");
    assert_eq!(
        closed,
        NetworkError::AccessDenied,
        "the paused refusal uses the access-denied application close code"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "the refused session reached no handler"
    );
    gate.open();
    let (mut reopened_client, reopened_server) =
        dialed(&mut server_endpoint, &client_endpoint, server_key).await;
    dispatch_one(&mut serving, &dispatcher, reopened_server, stop_rx.clone());
    assert_eq!(
        session_exchange(&mut reopened_client, b"again")
            .await
            .expect("served after reopening"),
        b"pong:again"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    let _ = stop_tx.send(true);
    while serving.join_next().await.is_some() {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dispatcher_born_with_a_closed_gate_refuses_the_first_session_then_admits() {
    let server = marked(0x0E);
    let client = marked(0x0F);
    let (server_key, client_key) = (key_of(&server), key_of(&client));
    let limits = Limits::new(4).expect("limits build");
    let mut server_endpoint = bound(&server, &[client_key], limits).await;
    let client_endpoint = bound(&client, &[server_key], limits).await;
    let slots = server_endpoint.admission_slots();
    let calls = Arc::new(AtomicUsize::new(0));
    let gate = AdmissionGate::closed();
    let dispatcher = Dispatcher::new(
        &server,
        &slots,
        &Allowlist::new(&[client_key]).expect("allowlist builds"),
        ServicePlan::of_handler(pong_handler(Arc::clone(&calls))),
        None,
    )
    .with_gate(gate.clone());
    let (first_client, first_server) =
        dialed(&mut server_endpoint, &client_endpoint, server_key).await;
    assert!(
        admit_or_reject(&dispatcher, first_server).is_none(),
        "a Dispatcher born closed refuses the first session"
    );
    assert_eq!(
        timeout(WAIT, first_client.closed())
            .await
            .expect("the first peer observes its close in time"),
        NetworkError::AccessDenied,
        "the born-closed refusal is AccessDenied"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0, "no handler was reached");
    gate.open();
    let (mut admitted_client, admitted_server) =
        dialed(&mut server_endpoint, &client_endpoint, server_key).await;
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut serving = JoinSet::new();
    dispatch_one(&mut serving, &dispatcher, admitted_server, stop_rx);
    assert_eq!(
        session_exchange(&mut admitted_client, b"after-open")
            .await
            .expect("admitted after reopening"),
        b"pong:after-open"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let _ = stop_tx.send(true);
    while serving.join_next().await.is_some() {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_at_its_session_cap_is_refused_while_another_key_and_a_released_place_are_served() {
    timeout(Duration::from_secs(90), per_key_session_cap())
        .await
        .expect("the per-key cap case finishes in time");
}

async fn per_key_session_cap() {
    let server = marked(0x21);
    let crowding = marked(0x22);
    let other = marked(0x23);
    let (server_key, crowding_key, other_key) =
        (key_of(&server), key_of(&crowding), key_of(&other));
    // One slot beyond the cap: a refused session that kept its permit would starve `other`.
    let pool = Limits::new(MAX_SESSIONS_PER_KEY + 1).expect("limits build");
    let dialer_limits = Limits::new(MAX_SESSIONS_PER_KEY + 4).expect("limits build");
    let mut server_endpoint = bound(&server, &[crowding_key, other_key], pool).await;
    let crowding_dialer = bound(&crowding, &[server_key], dialer_limits).await;
    let other_dialer = bound(&other, &[server_key], dialer_limits).await;
    let allow = Allowlist::new(&[crowding_key, other_key]).expect("allowlist builds");
    let dispatcher = Dispatcher::new(
        &server,
        &server_endpoint.admission_slots(),
        &allow,
        ServicePlan::of_handler(pong_handler(Arc::new(AtomicUsize::new(0)))),
        None,
    );
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut serving = JoinSet::new();
    let mut held = Vec::new();
    for _ in 0..MAX_SESSIONS_PER_KEY {
        let (client, session) = dialed(&mut server_endpoint, &crowding_dialer, server_key).await;
        dispatch_one(&mut serving, &dispatcher, session, stop_rx.clone());
        held.push(client);
    }
    assert_eq!(allow.live_sessions_of(&crowding_key), MAX_SESSIONS_PER_KEY);

    let (over_client, over_server) =
        dialed(&mut server_endpoint, &crowding_dialer, server_key).await;
    assert!(admit_or_reject(&dispatcher, over_server).is_none());
    assert_eq!(
        timeout(WAIT, over_client.closed())
            .await
            .expect("the refused peer observes the close in time"),
        NetworkError::Closed,
        "the cap is not a denial: a Client tries again"
    );
    let (_typed_client, typed_server) =
        dialed(&mut server_endpoint, &crowding_dialer, server_key).await;
    assert!(matches!(
        dispatcher.admit(typed_server),
        Err((_, Rejection::SessionLimit))
    ));
    assert_eq!(allow.live_sessions_of(&crowding_key), MAX_SESSIONS_PER_KEY);
    for client in &mut held {
        assert_eq!(
            session_exchange(client, b"held")
                .await
                .expect("an admitted session stays served"),
            b"pong:held"
        );
    }

    let (mut other_client, other_session) =
        dialed(&mut server_endpoint, &other_dialer, server_key).await;
    dispatch_one(&mut serving, &dispatcher, other_session, stop_rx.clone());
    assert_eq!(
        session_exchange(&mut other_client, b"other")
            .await
            .expect("another key is served while one is at its cap"),
        b"pong:other"
    );

    // Only the closed session's task can end; its end released the place and the permit.
    drop(held.pop());
    timeout(WAIT, serving.join_next())
        .await
        .expect("the closed session ends in time")
        .expect("a session task is present")
        .expect("the session task does not panic")
        .ok();
    assert_eq!(
        allow.live_sessions_of(&crowding_key),
        MAX_SESSIONS_PER_KEY - 1
    );
    let (mut again_client, again_server) =
        dialed(&mut server_endpoint, &crowding_dialer, server_key).await;
    dispatch_one(&mut serving, &dispatcher, again_server, stop_rx);
    assert_eq!(
        session_exchange(&mut again_client, b"again")
            .await
            .expect("a released place is taken again"),
        b"pong:again"
    );
    assert_eq!(allow.live_sessions_of(&crowding_key), MAX_SESSIONS_PER_KEY);

    let _ = stop_tx.send(true);
    timeout(WAIT, async { while serving.join_next().await.is_some() {} })
        .await
        .expect("the sessions end after the stop");
    assert_eq!(allow.live_session_count(), 0);
}

/// One real birthday-trial handover over loopback: the Server's session, over
/// `server_slots`, and the Client's one.
async fn delivered_hit(
    server: &Identity,
    client: &Identity,
    server_slots: &AdmissionSlots,
) -> (Session, Session) {
    let (server_key, client_key) = (key_of(server).to_iroh(), key_of(client).to_iroh());
    let limits = Limits::new(4).expect("limits build");
    let (server_sink, mut accepted) = HitSink::channel(Handover::new(
        server,
        &[client_key],
        limits,
        server_slots.clone(),
    ));
    let (client_sink, mut dialed) = HitSink::channel(Handover::new(
        client,
        &[server_key],
        limits,
        AdmissionSlots::of(4),
    ));
    let (server_socket, server_address) = udp_socket().await;
    let (client_socket, client_address) = udp_socket().await;
    let (server_done, client_done) = tokio::join!(
        server_sink.deliver(
            server_socket,
            client_address,
            HitDirection::AcceptExpected(client_key),
        ),
        client_sink.deliver(
            client_socket,
            server_address,
            HitDirection::Dial(server_key),
        ),
    );
    assert!(server_done && client_done, "the hit handshake completes");
    (
        accepted.recv().await.expect("the Server hit arrives"),
        dialed.recv().await.expect("the Client hit arrives"),
    )
}

/// The close of a refused hit reached its Client: without it the Client would
/// only learn by its idle timeout.
async fn assert_told_of_the_refusal(client: &Session) {
    assert_eq!(
        timeout(WAIT, client.closed())
            .await
            .expect("the refused Client observes the end in time"),
        NetworkError::Closed
    );
    assert_eq!(client.loss_token(), "peer-closed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_native_and_hit_pair_of_one_key_shares_its_cap_and_a_refused_hit_is_told_at_once() {
    timeout(Duration::from_secs(120), async {
        native_and_hit_pair(MAX_SESSIONS_PER_KEY - 2, true).await;
        native_and_hit_pair(MAX_SESSIONS_PER_KEY - 1, false).await;
    })
    .await
    .expect("the pair cases finish in time");
}

/// A key that already holds `held_before` places brings a native session, then a hit.
async fn native_and_hit_pair(held_before: usize, hit_admitted: bool) {
    let server = marked(0x24);
    let client = marked(0x25);
    let (server_key, client_key) = (key_of(&server), key_of(&client));
    let limits = Limits::new(4).expect("limits build");
    let slots = AdmissionSlots::of(2);
    let mut native = bound_shared(&server, &[client_key], limits, slots.clone()).await;
    let dialer = bound(&client, &[server_key], limits).await;
    let allow = Allowlist::new(&[client_key]).expect("allowlist builds");
    let calls = Arc::new(AtomicUsize::new(0));
    let dispatcher = Dispatcher::new(
        &server,
        &slots,
        &allow,
        ServicePlan::of_handler(pong_handler(calls)),
        None,
    );
    let (hit_session, hit_client) = delivered_hit(&server, &client, &slots).await;
    let (native_client, native_session) = dialed_shared(&mut native, &dialer, server_key).await;
    // Stand-ins for the sessions the key already holds, dead ones included.
    let held: Vec<_> = (0..held_before)
        .map(|_| {
            allow
                .register(client_key, native_session.close_handle())
                .expect("a free place")
        })
        .collect();

    let native_admitted =
        admit_or_reject(&dispatcher, native_session).expect("the native session fits");
    let admitted = admit_or_reject(&dispatcher, hit_session);
    assert_eq!(admitted.is_some(), hit_admitted);
    if hit_admitted {
        assert_eq!(allow.live_sessions_of(&client_key), MAX_SESSIONS_PER_KEY);
    } else {
        assert!(slots.try_admit().is_ok(), "the permit is free at once");
        assert_told_of_the_refusal(&hit_client).await;
    }
    drop((admitted, native_admitted, held, native_client, hit_client));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hit_resumed_at_the_session_cap_is_refused_and_its_client_is_told_at_once() {
    timeout(Duration::from_secs(90), async {
        let server = marked(0x26);
        let client = marked(0x27);
        let (server_key, client_key) = (key_of(&server), key_of(&client));
        let slots = AdmissionSlots::of(1);
        let (server_session, client_session) = delivered_hit(&server, &client, &slots).await;
        let client_resume = client_session
            .hit_resume()
            .expect("the Client keeps its hit socket for a resume");
        client_session.close();
        let allow = Allowlist::new(&[client_key]).expect("allowlist builds");
        // The other sessions of the key fill its cap; the lost one holds no place.
        let held: Vec<_> = (0..MAX_SESSIONS_PER_KEY)
            .map(|_| {
                allow
                    .register(client_key, server_session.close_handle())
                    .expect("a free place")
            })
            .collect();
        let calls = Arc::new(AtomicUsize::new(0));
        let dispatcher = Dispatcher::new(
            &server,
            &slots,
            &allow,
            ServicePlan::of_handler(pong_handler(Arc::clone(&calls))),
            None,
        );
        let (_stop_tx, stop_rx) = watch::channel(false);
        let mut serving = JoinSet::new();
        let parked = Arc::new(AtomicUsize::new(0));
        // The seam skips the first serve, so the task goes straight to the resume.
        spawn_session_forced_path_loss_for_tests(
            &mut serving,
            PathKind::Native,
            server_session,
            dispatcher,
            &stop_rx,
            4,
            Arc::clone(&parked),
            watch::channel(0).0,
        );
        wait_until(WAIT, || parked.load(Ordering::SeqCst) == 1).await;
        let resumed = timeout(
            WAIT,
            client_resume.open(HitDirection::Dial(server_key.to_iroh()), WAIT),
        )
        .await
        .expect("the resume handshake completes in time")
        .expect("the Client completes the resume handshake");
        assert_told_of_the_refusal(&resumed).await;
        let (_path, _report) = timeout(WAIT, serving.join_next())
            .await
            .expect("the refused task ends in time")
            .expect("one session task was dispatched")
            .expect("the session task does not panic");
        assert!(slots.try_admit().is_ok(), "the permit was released");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "no handler was reached");
        assert_eq!(allow.live_sessions_of(&client_key), held.len());
    })
    .await
    .expect("the refused resume case finishes in time");
}

/// Turns red if a Server that closes a punched session waits for it to come back, or if the
/// Client does not get the reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hit_that_the_server_closes_ends_its_task_and_tells_the_reason() {
    let (server, client) = (marked(0x28), marked(0x29));
    let client_key = key_of(&client);
    let slots = AdmissionSlots::of(1);
    let (session, hit_client) = delivered_hit(&server, &client, &slots).await;
    let allow = Allowlist::new(&[client_key]).expect("allowlist builds");
    let plan = ServicePlan::of_handler(pong_handler(Arc::default()));
    let dispatcher = Dispatcher::new(&server, &slots, &allow, plan, None);
    let admitted = admit_or_reject(&dispatcher, session).expect("the hit is admitted");
    let (_stop_tx, stop_rx) = watch::channel(false);
    let mut serving = JoinSet::new();
    let parked = Arc::new(AtomicUsize::new(0));
    spawn_session(
        &mut serving,
        PathKind::Native,
        admitted.into_inner(),
        dispatcher,
        &stop_rx,
        4,
        Arc::clone(&parked),
        watch::channel(0).0,
    );
    assert!(allow.close_sessions(client_key, b"goodbye"));
    let (_path, _report) = timeout(Duration::from_secs(5), serving.join_next())
        .await
        .expect("the task does not wait for a resume")
        .expect("one session task was dispatched")
        .expect("the session task does not panic");
    assert_eq!(parked.load(Ordering::SeqCst), 0);
    assert_eq!(crate::network::told(&hit_client).await, b"goodbye");
}
