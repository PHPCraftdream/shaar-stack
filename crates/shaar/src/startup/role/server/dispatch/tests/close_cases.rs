//! A close during dispatch joins the dispatched session worker, but does not
//! join or abort an escaped stream handle: the worker is joined while the
//! detached holder still runs and still holds its activated charge, and the
//! charge is released only when the detached holder drops the handle.

use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::identity::PeerKey;
use crate::network::{Allowlist, ForwardError, Handover, HitDirection, HitSink, Limits, Origin};
use crate::path::PathKind;
use crate::startup::facade::{ProgramBudget, ServerBudget};
use crate::startup::role::StreamHandler;
use crate::startup::role::server::dispatch::{Dispatcher, ServicePlan};
use crate::startup::role::server_close::{spawn_session, spawn_session_forced_path_loss_for_tests};

use super::helpers::{
    WAIT, bound, dialed, dispatch_one, marked, session_exchange, udp_socket, wait_until,
};

/// Signals its flag once when dropped, so destruction can be observed without
/// joining the task or future.
struct DropSignal(Arc<AtomicBool>);

impl Drop for DropSignal {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// A handler that reads one request, then moves the stream handle into a
/// detached task that nobody joins, then keeps its own task alive until the
/// close ends it. The detached task holds the stream until its own release.
fn escaping_handler(
    held: Arc<Notify>,
    release: Arc<Notify>,
    escaped: Arc<Notify>,
    hold: Arc<Notify>,
    detached_release: Arc<Notify>,
    detached_end: Arc<AtomicBool>,
    expected_peer: PeerKey,
) -> StreamHandler {
    Arc::new(move |peer: PeerKey, mut stream| {
        let held = Arc::clone(&held);
        let release = Arc::clone(&release);
        let escaped = Arc::clone(&escaped);
        let hold = Arc::clone(&hold);
        let detached_release = Arc::clone(&detached_release);
        let detached_end = Arc::clone(&detached_end);
        Box::pin(async move {
            assert_eq!(peer, expected_peer, "the served peer is the allowed key");
            let mut request = Vec::new();
            stream
                .read_to_end(&mut request)
                .await
                .expect("handler reads");
            held.notify_one();
            release.notified().await;
            let end = DropSignal(Arc::clone(&detached_end));
            tokio::spawn(async move {
                let _end = end;
                let _ = stream.write_all(&request).await;
                // The escaped handle holds the stream until its own release;
                // nobody joins this task.
                detached_release.notified().await;
                let _ = stream.shutdown().await;
                // The handle is gone, and its charge with it, before the signal.
                drop(stream);
            });
            escaped.notify_one();
            hold.notified().await;
        }) as Pin<Box<dyn Future<Output = ()> + Send>>
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_during_dispatch_joins_workers_but_not_an_escaped_handle() {
    let server = marked(0x31);
    let client = marked(0x32);
    let server_key = PeerKey::of(&server);
    let client_key = PeerKey::of(&client);
    let account = *server_key.as_bytes();
    // The account is registered AND activated from an isolated program budget,
    // exactly as a real Server fixture does; the dispatcher's gate comes only
    // from this registration.
    let budget = ProgramBudget::isolated(NonZeroU32::new(8)).expect("budget builds");
    let registration = ServerBudget::register(&budget, &server_key, 1)
        .expect("the Server key registers")
        .expect("an eight-stream budget registers an account");
    let _activation = registration.activate().expect("the account activates");
    let limits = Limits::new(4).expect("limits build");
    let mut server_endpoint = bound(&server, &[client_key], limits).await;
    let client_endpoint = bound(&client, &[server_key], limits).await;
    let (client_session, server_session) =
        dialed(&mut server_endpoint, &client_endpoint, server_key).await;
    let held = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let escaped = Arc::new(Notify::new());
    let hold = Arc::new(Notify::new());
    let detached_release = Arc::new(Notify::new());
    let detached_end = Arc::new(AtomicBool::new(false));
    let dispatcher = {
        let handler = escaping_handler(
            Arc::clone(&held),
            Arc::clone(&release),
            Arc::clone(&escaped),
            Arc::clone(&hold),
            Arc::clone(&detached_release),
            Arc::clone(&detached_end),
            client_key,
        );
        Dispatcher::new(
            &server,
            &server_endpoint.admission_slots(),
            &Allowlist::new(&[client_key]).expect("allowlist builds"),
            ServicePlan::of_handler(handler),
            Some(registration),
        )
    };
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut serving = JoinSet::new();
    dispatch_one(&mut serving, &dispatcher, server_session, stop_rx.clone());
    // The stream is dispatched: the handler reads the request, then escapes
    // its handle into a detached task and keeps the worker alive.
    let mut stream = client_session.open_stream().await.expect("stream opens");
    stream.write_all(b"hold").await.expect("the client writes");
    stream.shutdown().await.expect("the client half-closes");
    timeout(WAIT, held.notified())
        .await
        .expect("the handler took the stream");
    release.notify_one();
    timeout(WAIT, escaped.notified())
        .await
        .expect("the handle escaped");
    // The close happens DURING dispatch, while the worker serves and the
    // escaped handle is already out of it.
    let _ = stop_tx.send(true);
    let joined = timeout(WAIT, serving.join_next())
        .await
        .expect("the session worker joins in time")
        .expect("one session task was dispatched");
    let report = joined.expect("the session worker did not fail");
    assert!(
        report.is_ok(),
        "the close joined the dispatched worker cleanly"
    );
    // The escaped handle was not joined and not aborted: the detached holder
    // still runs — held on its own release — and its charge is still on the
    // activated account.
    assert_eq!(
        budget.charges(account),
        Some(1),
        "the escaped handle still holds its stream charge"
    );
    // The detached holder ends only through its own completion afterwards,
    // and its charge returns with the dropped handle.
    detached_release.notify_one();
    hold.notify_one();
    timeout(WAIT, async {
        while !detached_end.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the detached holder ends on its own");
    assert_eq!(budget.charges(account), Some(0), "the charge was released");
}

/// A handler that reads one request, blocks on a notified gate, then answers.
/// Its drop signal records that its callback future was destroyed, whether it
/// finished normally or was cancelled.
fn ordinary_handler(
    entered: Arc<Notify>,
    block: Arc<Notify>,
    destroyed: Arc<AtomicBool>,
    expected_peer: PeerKey,
) -> StreamHandler {
    Arc::new(move |peer: PeerKey, mut stream| {
        let entered = Arc::clone(&entered);
        let block = Arc::clone(&block);
        let destroyed = Arc::clone(&destroyed);
        Box::pin(async move {
            let _drop_signal = DropSignal(destroyed);
            assert_eq!(peer, expected_peer, "the served peer is the allowed key");
            let mut request = Vec::new();
            stream
                .read_to_end(&mut request)
                .await
                .expect("handler reads");
            entered.notify_one();
            block.notified().await;
            let _ = stream.write_all(&request).await;
            let _ = stream.shutdown().await;
        }) as Pin<Box<dyn Future<Output = ()> + Send>>
    })
}

/// The close joins the session worker through an ORDINARY charged stream: the
/// stream holds its charge on the activated account while its callback is
/// blocked, then its callback future is destroyed and its charge released by
/// the joined worker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_joins_the_worker_and_releases_an_ordinary_charged_stream() {
    let server = marked(0x33);
    let client = marked(0x34);
    let server_key = PeerKey::of(&server);
    let client_key = PeerKey::of(&client);
    let account = *server_key.as_bytes();
    let budget = ProgramBudget::isolated(NonZeroU32::new(8)).expect("budget builds");
    let registration = ServerBudget::register(&budget, &server_key, 1)
        .expect("the Server key registers")
        .expect("an eight-stream budget registers an account");
    let _activation = registration.activate().expect("the account activates");
    let limits = Limits::new(4).expect("limits build");
    let mut server_endpoint = bound(&server, &[client_key], limits).await;
    let client_endpoint = bound(&client, &[server_key], limits).await;
    let (client_session, server_session) =
        dialed(&mut server_endpoint, &client_endpoint, server_key).await;
    let entered = Arc::new(Notify::new());
    let block = Arc::new(Notify::new());
    let destroyed = Arc::new(AtomicBool::new(false));
    let dispatcher = {
        let handler = ordinary_handler(
            Arc::clone(&entered),
            Arc::clone(&block),
            Arc::clone(&destroyed),
            client_key,
        );
        Dispatcher::new(
            &server,
            &server_endpoint.admission_slots(),
            &Allowlist::new(&[client_key]).expect("allowlist builds"),
            ServicePlan::of_handler(handler),
            Some(registration),
        )
    };
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut serving = JoinSet::new();
    dispatch_one(&mut serving, &dispatcher, server_session, stop_rx.clone());
    let mut stream = client_session.open_stream().await.expect("stream opens");
    stream
        .write_all(b"charge")
        .await
        .expect("the client writes");
    stream.shutdown().await.expect("the client half-closes");
    timeout(WAIT, entered.notified())
        .await
        .expect("the callback took the stream and blocked");
    assert_eq!(
        budget.charges(account),
        Some(1),
        "the ordinary stream holds its charge while its callback is blocked"
    );
    // Stop while the callback remains blocked; the session join must destroy
    // it without waiting for the gate to be released.
    let _ = stop_tx.send(true);
    let joined = timeout(WAIT, serving.join_next())
        .await
        .expect("the session worker joins in time")
        .expect("one session task was dispatched");
    let report = joined.expect("the session worker did not fail");
    assert!(
        report.is_ok(),
        "the close joined the dispatched worker cleanly"
    );
    assert!(
        destroyed.load(Ordering::SeqCst),
        "the joined worker destroyed the callback future"
    );
    assert_eq!(
        budget.charges(account),
        Some(0),
        "the ordinary charge was released exactly with the joined worker"
    );
    assert!(serving.is_empty(), "no session task was left queued");
}

/// A resumed hit must pass the dispatcher's ingress again before serving.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hit_resume_rejects_foreign_server_provenance_before_service() {
    let server_a = marked(0x35);
    let server_b = marked(0x36);
    let client = marked(0x37);
    let server_a_key = PeerKey::of(&server_a);
    let server_b_key = PeerKey::of(&server_b);
    let client_key = PeerKey::of(&client);
    assert_ne!(
        server_a_key, server_b_key,
        "the two Server identities differ"
    );
    let limits = Limits::new(4).expect("limits build");
    let server_slots = crate::network::AdmissionSlots::of(limits.sessions);
    let (server_sink, mut accepted) = HitSink::channel(Handover::new(
        &server_a,
        &[client_key.to_iroh()],
        limits,
        server_slots.clone(),
    ));
    let client_handover = Handover::new(
        &client,
        &[server_a_key.to_iroh()],
        limits,
        crate::network::AdmissionSlots::of(limits.sessions),
    );
    let (client_sink, mut client_sessions) = HitSink::channel(client_handover);
    let (server_socket, server_address) = udp_socket().await;
    let (client_socket, client_address) = udp_socket().await;
    let (delivered, client_delivered) = tokio::join!(
        server_sink.deliver(
            server_socket,
            client_address,
            HitDirection::AcceptExpected(client_key.to_iroh()),
        ),
        client_sink.deliver(
            client_socket,
            server_address,
            HitDirection::Dial(server_a_key.to_iroh()),
        ),
    );
    assert!(
        delivered && client_delivered,
        "both real HitSinks complete and deliver the handshake",
    );
    let client_session = client_sessions
        .recv()
        .await
        .expect("the client hit arrives");
    let client_resume = client_session
        .hit_resume()
        .expect("the client keeps its hit socket for resume");
    client_session.close();
    let server_session = accepted.recv().await.expect("the hit session is delivered");
    let origin = server_session
        .accepted_by()
        .expect("hit records its origin");
    assert_eq!(origin.local, server_a_key, "the hit belongs to Server A");
    assert_eq!(
        origin.pool,
        Origin::pool_token(&server_slots),
        "the hit uses the dispatcher's shared pool",
    );

    let entries = Arc::new(AtomicUsize::new(0));
    let budget = ProgramBudget::isolated(NonZeroU32::new(8)).expect("budget builds");
    let registration = ServerBudget::register(&budget, &server_b_key, 1)
        .expect("Server B registers")
        .expect("the stream budget registers an account");
    let _activation = registration.activate().expect("Server B activates");
    let dispatcher = Dispatcher::new(
        &server_b,
        &server_slots,
        &Allowlist::new(&[client_key]).expect("allowlist builds"),
        ServicePlan::of_handler(super::helpers::pong_handler(Arc::clone(&entries))),
        Some(registration),
    );
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut serving = JoinSet::new();
    let parked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let notify = watch::channel(0).0;
    // This test-only seam skips the first serve to trigger the real resume path.
    spawn_session_forced_path_loss_for_tests(
        &mut serving,
        PathKind::Native,
        server_session,
        dispatcher,
        &stop_rx,
        limits.sessions,
        Arc::clone(&parked),
        notify,
    );
    timeout(
        WAIT,
        wait_until(WAIT, || parked.load(Ordering::Relaxed) == 1),
    )
    .await
    .expect("the real session task parks before resume");
    tokio::task::yield_now().await;
    let mut resumed_client = timeout(
        WAIT,
        client_resume.open(HitDirection::Dial(server_a_key.to_iroh()), WAIT),
    )
    .await
    .expect("the client resume handshake completes in time")
    .expect("the client completes the real resume handshake");
    let attempted = timeout(
        WAIT,
        session_exchange(&mut resumed_client, b"must-not-serve"),
    )
    .await
    .expect("the resumed OPEN reaches a terminal result");
    assert!(
        attempted.is_err(),
        "the foreign-local-key resume is rejected"
    );
    let joined = timeout(WAIT, serving.join_next())
        .await
        .expect("the rejected session task terminates")
        .expect("one session task was dispatched")
        .expect("the session task does not panic");
    assert_eq!(joined.0, PathKind::Native);
    assert!(
        matches!(&joined.1, Err(ForwardError::PathUnavailable)),
        "the task ends with its original forced path loss: {:?}",
        joined.1
    );
    assert_eq!(
        entries.load(Ordering::SeqCst),
        0,
        "the handler never starts"
    );
    assert!(serving.is_empty(), "the rejected session task is joined");
    let _ = stop_tx.send(true);
}

/// Unique prefixed seeds for the parked-gate resume case, so they cannot
/// collide with any single-byte seed suite elsewhere in the test binary.
fn parked_gate_seed(tag: u8) -> crate::identity::Identity {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"l2Pg");
    seed[4] = tag;
    crate::identity::Identity::from_seed(seed)
}

/// A resumed hit re-enters the SAME ingress, so a closed admission gate
/// refuses the resume before service: the client observes the refusal, the
/// handler never runs, and the session task still ends with its original
/// forced path loss.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hit_resume_refused_while_the_admission_gate_is_closed() {
    let server_a = parked_gate_seed(0x01);
    let client = parked_gate_seed(0x02);
    let server_a_key = PeerKey::of(&server_a);
    let client_key = PeerKey::of(&client);
    let limits = Limits::new(4).expect("limits build");
    let server_slots = crate::network::AdmissionSlots::of(limits.sessions);
    let (server_sink, mut accepted) = HitSink::channel(Handover::new(
        &server_a,
        &[client_key.to_iroh()],
        limits,
        server_slots.clone(),
    ));
    let client_handover = Handover::new(
        &client,
        &[server_a_key.to_iroh()],
        limits,
        crate::network::AdmissionSlots::of(limits.sessions),
    );
    let (client_sink, mut client_sessions) = HitSink::channel(client_handover);
    let (server_socket, server_address) = udp_socket().await;
    let (client_socket, client_address) = udp_socket().await;
    let (delivered, client_delivered) = tokio::join!(
        server_sink.deliver(
            server_socket,
            client_address,
            HitDirection::AcceptExpected(client_key.to_iroh()),
        ),
        client_sink.deliver(
            client_socket,
            server_address,
            HitDirection::Dial(server_a_key.to_iroh()),
        ),
    );
    assert!(
        delivered && client_delivered,
        "both real HitSinks complete and deliver the handshake",
    );
    let client_session = client_sessions
        .recv()
        .await
        .expect("the client hit arrives");
    let client_resume = client_session
        .hit_resume()
        .expect("the client keeps its hit socket for resume");
    client_session.close();
    let server_session = accepted.recv().await.expect("the hit session is delivered");
    let origin = server_session
        .accepted_by()
        .expect("hit records its origin");
    assert_eq!(origin.local, server_a_key, "the hit belongs to Server A");
    assert_eq!(
        origin.pool,
        Origin::pool_token(&server_slots),
        "the hit uses the dispatcher's shared pool",
    );

    let entries = Arc::new(AtomicUsize::new(0));
    let gate = crate::startup::role::server::dispatch::AdmissionGate::new();
    let dispatcher = Dispatcher::new(
        &server_a,
        &server_slots,
        &Allowlist::new(&[client_key]).expect("allowlist builds"),
        ServicePlan::of_handler(super::helpers::pong_handler(Arc::clone(&entries))),
        None,
    )
    .with_gate(gate.clone());
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut serving = JoinSet::new();
    let parked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let notify = watch::channel(0).0;
    // This test-only seam skips the first serve to trigger the real resume path.
    spawn_session_forced_path_loss_for_tests(
        &mut serving,
        PathKind::Native,
        server_session,
        dispatcher,
        &stop_rx,
        limits.sessions,
        Arc::clone(&parked),
        notify,
    );
    timeout(
        WAIT,
        wait_until(WAIT, || parked.load(Ordering::Relaxed) == 1),
    )
    .await
    .expect("the real session task parks before resume");
    tokio::task::yield_now().await;
    // Close the gate BEFORE the resumed hit re-enters the ingress.
    gate.close();
    let mut resumed_client = timeout(
        WAIT,
        client_resume.open(HitDirection::Dial(server_a_key.to_iroh()), WAIT),
    )
    .await
    .expect("the client resume handshake completes in time")
    .expect("the client completes the real resume handshake");
    let attempted = timeout(
        WAIT,
        session_exchange(&mut resumed_client, b"must-not-serve"),
    )
    .await
    .expect("the resumed OPEN reaches a terminal result");
    assert!(
        attempted.is_err(),
        "the resume behind the closed gate is refused instead of served"
    );
    let joined = timeout(WAIT, serving.join_next())
        .await
        .expect("the refused session task terminates")
        .expect("one session task was dispatched")
        .expect("the session task does not panic");
    assert_eq!(joined.0, PathKind::Native);
    assert!(
        matches!(&joined.1, Err(ForwardError::PathUnavailable)),
        "the task ends with its original forced path loss: {:?}",
        joined.1
    );
    assert_eq!(
        entries.load(Ordering::SeqCst),
        0,
        "the handler never starts"
    );
    assert!(serving.is_empty(), "the refused session task is joined");
    let _ = stop_tx.send(true);
}

/// Removing the key of a live HIT session ends its task at once: the local
/// close must not be taken for a lost path and park a 20 s resume.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removing_the_key_of_a_live_hit_session_parks_no_resume() {
    let server = parked_gate_seed(0x03);
    let client = parked_gate_seed(0x04);
    let (server_key, client_key) = (PeerKey::of(&server), PeerKey::of(&client));
    let limits = Limits::new(4).expect("limits build");
    let slots = crate::network::AdmissionSlots::of(limits.sessions);
    let (server_sink, mut accepted) = HitSink::channel(Handover::new(
        &server,
        &[client_key.to_iroh()],
        limits,
        slots.clone(),
    ));
    let (client_sink, mut dialed) = HitSink::channel(Handover::new(
        &client,
        &[server_key.to_iroh()],
        limits,
        crate::network::AdmissionSlots::of(limits.sessions),
    ));
    let (server_socket, server_address) = udp_socket().await;
    let (client_socket, client_address) = udp_socket().await;
    let (delivered, client_delivered) = tokio::join!(
        server_sink.deliver(
            server_socket,
            client_address,
            HitDirection::AcceptExpected(client_key.to_iroh()),
        ),
        client_sink.deliver(
            client_socket,
            server_address,
            HitDirection::Dial(server_key.to_iroh()),
        ),
    );
    assert!(delivered && client_delivered, "the hit handshake completes");
    let mut client_session = dialed.recv().await.expect("the client hit arrives");
    let server_session = accepted.recv().await.expect("the server hit arrives");
    let allow = Allowlist::new(&[client_key]).expect("allowlist builds");
    let entries = Arc::new(AtomicUsize::new(0));
    let dispatcher = Dispatcher::new(
        &server,
        &slots,
        &allow,
        ServicePlan::of_handler(super::helpers::pong_handler(Arc::clone(&entries))),
        None,
    );
    let admitted =
        crate::startup::role::server::dispatch::admit_or_reject(&dispatcher, server_session)
            .expect("the ingress admits the hit");
    let (_stop_tx, stop_rx) = watch::channel(false);
    let mut serving = JoinSet::new();
    let parked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    spawn_session(
        &mut serving,
        PathKind::Native,
        admitted.into_inner(),
        dispatcher,
        &stop_rx,
        limits.sessions,
        Arc::clone(&parked),
        watch::channel(0).0,
    );
    let served = timeout(WAIT, session_exchange(&mut client_session, b"live"))
        .await
        .expect("the live hit answers in time")
        .expect("the live hit serves");
    assert_eq!(served.as_slice(), b"pong:live");
    allow
        .remove(client_key, true)
        .expect("the removal succeeds");
    let (kind, outcome) = timeout(WAIT, serving.join_next())
        .await
        .expect("the task ends without waiting for a resume")
        .expect("one session task was dispatched")
        .expect("the session task does not panic");
    assert_eq!(kind, PathKind::Native);
    assert!(
        matches!(outcome, Err(ForwardError::AccessDenied)),
        "a removal is not a lost path: {outcome:?}"
    );
    assert_eq!(parked.load(Ordering::Relaxed), 0, "no resume is parked");
    assert_eq!(allow.live_session_count(), 0);
}
