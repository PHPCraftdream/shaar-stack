use std::sync::Barrier;

use iroh::endpoint::ApplicationClose;
use tokio::sync::oneshot;

use super::cleanup::*;
use super::*;
use crate::identity::Identity;
use crate::network::{Allowlist, Endpoint, KeyAccess, Limits, Refusal};

#[test]
fn submit_without_a_role_context_is_rejected() {
    assert!(submit(async {}).is_err());
}

#[test]
fn a_full_queue_hands_the_future_back_to_the_caller() {
    let queue = new_queue();
    let _scope = enter(&queue);
    for _ in 0..MAX_QUEUED {
        assert!(submit(async {}).is_ok());
    }
    assert!(submit(async {}).is_err(), "the bound hands the future back");
    drop(_scope);
    assert!(current().is_none(), "the scope restored the thread");
}

#[tokio::test]
async fn a_close_unfinished_at_the_role_end_is_left_to_the_final_drain() {
    let queue = new_queue();
    let (started_tx, started) = oneshot::channel::<()>();
    let (gate, gated) = oneshot::channel::<()>();
    let (closed_tx, mut closed) = oneshot::channel::<()>();
    {
        let _scope = enter(&queue);
        let close = async move {
            let _ = started_tx.send(());
            let _ = gated.await;
            let _ = closed_tx.send(());
        };
        assert!(submit(close).is_ok());
    }
    // The role ends only once the live drain is inside the close.
    drain_beside(&queue, started).await.expect("the close runs");
    assert!(closed.try_recv().is_err());
    gate.send(()).expect("the close was kept, not dropped");
    drain_and_quiesce(queue).await;
    assert_eq!(closed.try_recv(), Ok(()));
}

#[tokio::test]
async fn an_entered_scope_restores_the_previous_role_queue() {
    let outer = new_queue();
    let inner = new_queue();
    let (inner_tx, mut inner_rx) = tokio::sync::oneshot::channel::<&'static str>();
    let (outer_tx, mut outer_rx) = tokio::sync::oneshot::channel::<&'static str>();
    let _outer_scope = enter(&outer);
    assert!(submit(async {}).is_ok());
    {
        let _inner_scope = enter(&inner);
        assert!(submit(async {}).is_ok());
        assert!(
            submit(async move {
                let _ = inner_tx.send("inner");
            })
            .is_ok()
        );
    }
    // The outer role's queue is active again, untouched by the inner
    // scope: two interleaved roles never share one TLS slot. Each
    // queue's own drain runs only its own closes, proven by receipts.
    assert!(submit(async {}).is_ok());
    assert!(
        submit(async move {
            let _ = outer_tx.send("outer");
        })
        .is_ok()
    );
    drain_and_quiesce(inner.clone()).await;
    drain_and_quiesce(outer).await;
    assert_eq!(inner_rx.try_recv(), Ok("inner"));
    assert_eq!(outer_rx.try_recv(), Ok("outer"));
}

#[tokio::test]
async fn a_quiescence_wait_releases_exactly_when_the_last_lease_drops() {
    use std::task::Poll;

    let queue = new_queue();
    let lease = acquire_lease(Some(&queue));

    // The spawned waiter registers its quiescence waiter on its very
    // first poll — that registration is synchronous and happens under
    // the queue lock BEFORE the await point. It signals both a
    // registration receipt (after the first poll) and a completion
    // receipt (after quiesce resolves). Waiting on the registration
    // receipt — never on time — makes the ordering deterministic:
    // once the receipt has arrived, the queue provably holds the
    // waiter, and quiesce cannot have completed because the waiter is
    // only released inside `ActivityLease::drop`, on the last lease
    // drop.
    // A oneshot receiver has no non-consuming peek, so the
    // nonblocking proof uses a `done` flag set immediately before
    // the completion send: reading it after the registration
    // rendezvous is a time-free check that quiesce has not yet
    // resolved, while the awaited receipt below still proves the
    // last lease drop wakes the waiter.
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done_for_waiter = done.clone();
    let (registered_tx, registered_rx) = oneshot::channel::<()>();
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let queue_for_waiter = queue.clone();
    let wait = tokio::spawn(async move {
        let mut quiesce = Box::pin(quiesce(&queue_for_waiter));
        let first_poll = {
            let waker = futures::task::noop_waker_ref();
            let mut cx = std::task::Context::from_waker(waker);
            quiesce.as_mut().poll(&mut cx)
        };
        // With the lease still held, the first poll must not resolve:
        // a mutation making quiesce return while wrapped work is live
        // fails exactly here.
        assert!(
            matches!(first_poll, Poll::Pending),
            "quiesce must stay pending while a lease is live"
        );
        let _ = registered_tx.send(());
        quiesce.await;
        done_for_waiter.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = done_tx.send(());
    });

    // Deterministic rendezvous: the waiter has registered while the
    // lease is still held.
    registered_rx
        .await
        .expect("the waiter registered its quiescence wait");
    // No timing oracle: by construction above, the queue still holds
    // the lease and the waiter, so completion here would mean quiesce
    // resolved before the last lease drop.
    assert!(
        !done.load(std::sync::atomic::Ordering::SeqCst),
        "quiesce must not complete before the last lease drop"
    );

    // The intentionally cancelled quiescence wait stays meaningful:
    // poll it once so its registration actually happens (like the
    // spawned waiter's), assert it is pending while the lease is live,
    // then drop it — a cancelled wait leaves only a stale receipt in
    // the waiter list, and the next release drains exactly the
    // registered set.
    let queue_for_cancelled = queue.clone();
    let mut cancelled = Box::pin(async move { quiesce(&queue_for_cancelled).await });
    let cancelled_poll = {
        let waker = futures::task::noop_waker_ref();
        let mut cx = std::task::Context::from_waker(waker);
        cancelled.as_mut().poll(&mut cx)
    };
    assert!(
        matches!(cancelled_poll, Poll::Pending),
        "the cancelled wait registers and stays pending while the lease is live"
    );
    drop(cancelled);

    // Drop the last lease; the registered waiter must be woken.
    drop(lease);
    // Liveness bound only: a mutation that removes the last-lease wake
    // makes this hang and the timeout fail, while the ordering
    // assertions above remain time-free.
    tokio::time::timeout(std::time::Duration::from_secs(5), done_rx)
        .await
        .expect("the last lease drop wakes the registered waiter")
        .expect("the completion receipt arrives");
    wait.await.expect("the waiter task completes");
}

#[tokio::test]
async fn quiesce_resolves_immediately_when_no_wrapped_work_is_live() {
    let queue = new_queue();
    tokio::time::timeout(std::time::Duration::from_secs(1), quiesce(&queue))
        .await
        .expect("an already-quiet queue resolves without waiting");
    // An inert lease (a context without a role queue) counts nothing;
    // dropping it must not touch this queue's own activity count.
    let inert = acquire_lease(None);
    drop(inert);
}

#[test]
fn an_open_connection_is_paths_gone_and_each_close_reason_has_its_own_token() {
    assert_eq!(loss_token(None), "paths-gone");
    let application = ConnectionError::ApplicationClosed(ApplicationClose {
        error_code: VarInt::from_u32(0),
        reason: "".into(),
    });
    assert_eq!(loss_token(Some(&application)), "peer-closed");
    assert_eq!(loss_token(Some(&ConnectionError::TimedOut)), "timed-out");
    assert_eq!(loss_token(Some(&ConnectionError::Reset)), "reset");
    assert_eq!(loss_token(Some(&ConnectionError::LocallyClosed)), "local");
    assert_eq!(loss_token(Some(&ConnectionError::VersionMismatch)), "other");
}

fn cap_identity(tag: u8) -> Identity {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"cap4");
    Identity::from_seed(seed)
}

fn cap_key(tag: u8) -> PeerKey {
    PeerKey::of(&cap_identity(tag))
}

#[tokio::test]
async fn composed_observer_retains_an_unsampled_remote_close_after_removal() {
    use crate::network::session::observe;
    use std::sync::{Arc, Mutex};

    let (server, client, dialed, accepted) = live_pair().await;
    let published = Arc::new(Mutex::new(Vec::new()));
    let reader = Arc::clone(&published);
    let history = observe::History::default();
    let observer_history = history.clone();
    let observer = observe::ConnectionObserver::dynamic_with_history(
        move || Some((None, reader.lock().unwrap().clone())),
        observer_history,
    );
    assert_eq!(observer.snapshot().state, observe::ConnectionState::Waiting);

    let connection_view = accepted.connection_observer();
    published
        .lock()
        .unwrap()
        .push((crate::path::StreamPath::Native, connection_view));
    history.publish(&(None, published.lock().unwrap().clone()));
    dialed
        .close_handle()
        .close(VarInt::from_u32(0), b"remote reason");
    tokio::time::timeout(std::time::Duration::from_secs(5), accepted.closed())
        .await
        .expect("the remote close reaches the accepted session");
    drop(accepted);
    published.lock().unwrap().clear();

    assert_eq!(
        observer.snapshot().last_close_reason.as_deref(),
        Some("remote reason")
    );
    server.close().await;
    client.close().await;
}

/// One real loopback connection that fills registry entries; the registry takes the key
/// from its caller. Both endpoints and both sessions must stay alive.
async fn live_pair() -> (Endpoint, Endpoint, Session, Session) {
    let loopback: std::net::SocketAddr = "127.0.0.1:0".parse().expect("loopback bind address");
    let limits = Limits::new(1).expect("limits build");
    let (server_key, client_key) = (cap_key(1), cap_key(2));
    let mut server = Endpoint::bind(
        &cap_identity(1),
        loopback,
        Allowlist::new(&[client_key]).expect("allowlist builds"),
        limits,
    )
    .await
    .expect("the server endpoint binds");
    let client = Endpoint::bind(&cap_identity(2), loopback, Allowlist::default(), limits)
        .await
        .expect("the client endpoint binds");
    let address = server.local_addr();
    let (dialed, accepted) = tokio::join!(client.connect(server_key, address), server.accept());
    let (dialed, accepted) = (
        dialed.expect("the client session opens"),
        accepted.expect("the server session is accepted"),
    );
    (server, client, dialed, accepted)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_key_holds_at_most_its_session_cap_and_every_release_frees_one_place() {
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let (server, client, dialed, accepted) = live_pair().await;
        let (capped, other) = (cap_key(3), cap_key(4));
        let table = Allowlist::new(&[capped, other]).expect("allowlist builds");
        let register = |key| table.register(key, accepted.close_handle());

        let mut held = Vec::new();
        for _ in 0..MAX_SESSIONS_PER_KEY - 1 {
            held.push(register(capped).expect("below the cap"));
        }
        assert_eq!(table.live_sessions_of(&capped), MAX_SESSIONS_PER_KEY - 1);
        held.push(register(capped).expect("the last place of the key"));
        assert!(
            matches!(register(capped), Err(Refusal::Full)),
            "over the cap"
        );
        assert_eq!(table.live_session_count(), MAX_SESSIONS_PER_KEY);

        let others: Vec<_> = (0..MAX_SESSIONS_PER_KEY)
            .map(|_| register(other).expect("another key keeps all its places"))
            .collect();
        assert!(matches!(register(other), Err(Refusal::Full)));

        drop(held.pop());
        assert_eq!(table.live_sessions_of(&capped), MAX_SESSIONS_PER_KEY - 1);
        held.push(register(capped).expect("a released place is taken again"));
        assert!(matches!(register(capped), Err(Refusal::Full)));
        assert_eq!(table.live_sessions_of(&other), MAX_SESSIONS_PER_KEY);

        // A refused access state is not the cap, and it forgets no held place.
        table
            .set_access(capped, KeyAccess::Refused)
            .expect("a present key can be refused");
        assert!(matches!(register(capped), Err(Refusal::Inactive)));
        table
            .set_access(capped, KeyAccess::Active)
            .expect("a present key reopens");
        assert!(matches!(register(capped), Err(Refusal::Full)));

        // The permit of a closed connection is held until its lease drops.
        accepted
            .close_handle()
            .close(VarInt::from_u32(0), b"closed");
        assert!(matches!(register(capped), Err(Refusal::Full)));

        // A removal revokes the sessions, but their permits stay held until the leases
        // drop: the returning key finds its places taken, and none of them is live.
        table.remove(capped, true).expect("a removal succeeds");
        table.allow(capped).expect("the key returns");
        assert!(held.iter().all(SessionLease::is_revoked));
        assert_eq!(table.live_sessions_of(&capped), 0);
        assert_eq!(table.live_session_count(), others.len());
        assert!(
            matches!(register(capped), Err(Refusal::Full)),
            "no doubling"
        );
        drop(held.pop());
        let returned = register(capped).expect("one revoked lease freed one place");
        assert!(!returned.is_revoked());
        assert!(matches!(register(capped), Err(Refusal::Full)));
        assert_eq!(table.live_sessions_of(&capped), 1);
        drop(held);
        let fresh: Vec<_> = (1..MAX_SESSIONS_PER_KEY)
            .map(|_| register(capped).expect("the other places are free again"))
            .collect();
        assert_eq!(table.live_sessions_of(&capped), MAX_SESSIONS_PER_KEY);
        assert!(matches!(register(capped), Err(Refusal::Full)));

        drop((returned, fresh, others));
        assert_eq!(table.live_session_count(), 0);
        drop((dialed, accepted));
        server.close().await;
        client.close().await;
    })
    .await
    .expect("session cap deadline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn racing_registrations_and_releases_neither_leak_nor_double_count_a_place() {
    const RACERS: usize = 4 * MAX_SESSIONS_PER_KEY;
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let (server, client, dialed, accepted) = live_pair().await;
        let capped = cap_key(3);
        let table = Allowlist::new(&[capped]).expect("allowlist builds");
        let handle = accepted.close_handle();
        let barrier = Barrier::new(RACERS);

        // All at once on an empty key: exactly the cap wins, whatever the order.
        let raced: Vec<_> = std::thread::scope(|scope| {
            let racers: Vec<_> = (0..RACERS)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        table.register(capped, handle.clone()).ok()
                    })
                })
                .collect();
            racers
                .into_iter()
                .map(|racer| racer.join().expect("a racer ends"))
                .collect()
        });
        assert_eq!(raced.iter().flatten().count(), MAX_SESSIONS_PER_KEY);
        assert_eq!(table.live_sessions_of(&capped), MAX_SESSIONS_PER_KEY);
        drop(raced);

        // Releases interleaved with registrations.
        std::thread::scope(|scope| {
            for _ in 0..RACERS {
                scope.spawn(|| {
                    barrier.wait();
                    for _ in 0..64 {
                        let lease = table.register(capped, handle.clone());
                        assert!(table.live_sessions_of(&capped) <= MAX_SESSIONS_PER_KEY);
                        drop(lease);
                    }
                });
            }
        });
        assert_eq!(table.live_session_count(), 0, "no place leaked");
        let refill: Vec<_> = (0..MAX_SESSIONS_PER_KEY)
            .map(|_| {
                table
                    .register(capped, handle.clone())
                    .expect("a free place")
            })
            .collect();
        assert!(matches!(
            table.register(capped, handle.clone()),
            Err(Refusal::Full)
        ));

        drop(refill);
        drop((dialed, accepted));
        server.close().await;
        client.close().await;
    })
    .await
    .expect("session cap race deadline");
}
