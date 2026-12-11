//! A handler panic — in the factory call or while the future is polled —
//! fails exactly the one stream, never the session: the peer loses the first
//! stream, gets the exact-byte echo on the next one, and the dispatched
//! session task ends cleanly with one failed and one completed stream.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::identity::PeerKey;
use crate::network::{Allowlist, Limits};
use crate::startup::role::StreamHandler;
use crate::startup::role::server::dispatch::{Dispatcher, ServicePlan};

use super::helpers::{WAIT, bound, dialed, dispatch_one, marked, session_exchange};

/// Which first stream a handler fails: the synchronous factory call, or the
/// polled future.
#[derive(Clone, Copy)]
enum PanicMode {
    Factory,
    Poll,
}

/// A handler whose FIRST stream fails — in the factory call or while the
/// future is polled, by `mode` — and whose later streams echo exactly.
fn panic_then_echo_handler(mode: PanicMode, calls: Arc<AtomicUsize>) -> StreamHandler {
    Arc::new(move |_peer: PeerKey, mut stream| {
        let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
        if first && matches!(mode, PanicMode::Factory) {
            panic!("handler factory panicked");
        }
        Box::pin(async move {
            if first && matches!(mode, PanicMode::Poll) {
                panic!("handler panicked while polled");
            }
            let mut request = Vec::new();
            stream
                .read_to_end(&mut request)
                .await
                .expect("handler reads");
            let mut reply = b"echo:".to_vec();
            reply.extend(request);
            stream.write_all(&reply).await.expect("handler writes");
            stream.shutdown().await.expect("handler shuts down");
        }) as Pin<Box<dyn Future<Output = ()> + Send>>
    })
}

/// One full panic scenario for one panic mode.
async fn handler_panic_case(mode: PanicMode) {
    let server = marked(0x21);
    let client = marked(0x22);
    let server_key = PeerKey::of(&server);
    let client_key = PeerKey::of(&client);
    let limits = Limits::new(4).expect("limits build");
    let mut server_endpoint = bound(&server, &[client_key], limits).await;
    let client_endpoint = bound(&client, &[server_key], limits).await;
    let (mut client_session, server_session) =
        dialed(&mut server_endpoint, &client_endpoint, server_key).await;
    let dispatcher = {
        let handler = panic_then_echo_handler(mode, Arc::new(AtomicUsize::new(0)));
        Dispatcher::new(
            &server,
            &server_endpoint.admission_slots(),
            &Allowlist::new(&[client_key]).expect("allowlist builds"),
            ServicePlan::of_handler(handler),
            None,
        )
    };
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut serving = JoinSet::new();
    dispatch_one(&mut serving, &dispatcher, server_session, stop_rx.clone());
    // The first stream hits the panicking handler and fails for the peer.
    let first = session_exchange(&mut client_session, b"one").await;
    assert!(first.is_err(), "the panicking stream fails for the peer");
    // The session itself keeps serving: the next stream echoes exactly.
    let second = session_exchange(&mut client_session, b"two").await;
    assert_eq!(second.expect("the session keeps serving"), b"echo:two");
    let _ = stop_tx.send(true);
    let joined = timeout(WAIT, serving.join_next())
        .await
        .expect("the session task joins in time")
        .expect("one session task was dispatched");
    let report = joined.expect("the session task did not fail");
    let report = report.expect("the session ended without a forward error");
    assert_eq!(report.failed, 1, "exactly one stream failed");
    // The stop may cancel a worker that has already echoed; the exact echo above proves it.
    assert_eq!(
        report.completed + report.cancelled,
        1,
        "the other stream was served"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handler_panic_fails_one_stream_not_the_session() {
    timeout(
        Duration::from_secs(60),
        handler_panic_case(PanicMode::Factory),
    )
    .await
    .expect("the factory-panic case finishes in time");
    timeout(Duration::from_secs(60), handler_panic_case(PanicMode::Poll))
        .await
        .expect("the polling-panic case finishes in time");
}
