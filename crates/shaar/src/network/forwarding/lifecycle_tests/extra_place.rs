//! The extra setup-only place: freeing it re-arms the serve loop's accept arm.

use std::{sync::Arc, time::Duration};

use futures::future::try_join_all;
use tokio::sync::{Semaphore, mpsc, oneshot};

use super::super::{ServiceStream, StreamGate, protocol, tests::sessions};
use crate::{
    identity::{Identity, PeerKey},
    network::{Session, admission::budget::Budget},
};

/// The served session's Server identity key (seed 71, as in `sessions`).
fn server_key() -> PeerKey {
    PeerKey::from_bytes(Identity::from_seed([71; 32]).public_key_bytes()).unwrap()
}

/// One raw valid OPEN on the client connection.
async fn raw_open(session: &Session) -> (iroh::endpoint::SendStream, iroh::endpoint::RecvStream) {
    let (mut send, recv) = session.connection.open_bi().await.unwrap();
    send.write_all(&[1]).await.unwrap();
    (send, recv)
}

async fn status(recv: &mut iroh::endpoint::RecvStream) -> u8 {
    let mut byte = [0];
    recv.read_exact(&mut byte).await.unwrap();
    byte[0]
}

async fn assert_silent(recv: &mut iroh::endpoint::RecvStream) {
    let mut byte = [0];
    let read = tokio::time::timeout(Duration::from_millis(300), recv.read_exact(&mut byte));
    assert!(read.await.is_err(), "a slot-blocked open has no status");
}

/// The extra worker is admitted after the serve loop has already seen the
/// last completion: nothing but the freed place can re-arm the accept arm.
/// The test holds one of the sixteen slots to fix that order.
#[tokio::test(flavor = "multi_thread")]
async fn a_freed_extra_place_accepts_the_next_open_with_no_other_worker_ending() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, client, mut accepted, connected) = sessions().await;
        let key = server_key();
        let budget = Budget::new(Some(16)).expect("positive total");
        let registration = budget.register(*key.as_bytes(), 1).expect("registration");
        let _activation = registration.activate().expect("activation");
        let gate = StreamGate::new(budget.clone(), &key);
        let slots = Arc::clone(&gate.slots);
        let held = Arc::clone(&slots)
            .try_acquire_owned()
            .expect("an idle gate has a free slot");
        let release = Arc::new(Semaphore::new(0));
        let (started_send, mut started) = mpsc::channel::<()>(32);
        let waiting = Arc::clone(&release);
        let handler = move |_peer: PeerKey, stream: ServiceStream| {
            let release = Arc::clone(&waiting);
            let started = started_send.clone();
            async move {
                let _stream = stream;
                let _ = started.send(()).await;
                release.acquire().await.expect("open").forget();
            }
        };
        let (stop, stopped) = oneshot::channel();
        let client_side = async {
            let running = try_join_all((0..15).map(|_| connected.open_stream()))
                .await
                .expect("fifteen admissions");
            for _ in 0..15 {
                started.recv().await.expect("handler started");
            }
            // The sixteenth worker waits for a slot; the seventeenth is the extra one.
            let (_send16, mut recv16) = raw_open(&connected).await;
            assert_silent(&mut recv16).await;
            let (_send17, mut recv17) = raw_open(&connected).await;
            assert_silent(&mut recv17).await;
            release.add_permits(1);
            assert_eq!(status(&mut recv16).await, 0);
            // The ended worker is joined while the extra one still waits.
            assert_silent(&mut recv17).await;
            drop(held);
            assert_eq!(status(&mut recv17).await, 0);
            // Sixteen charges: an accepted open is refused at once.
            let (_send18, mut recv18) = raw_open(&connected).await;
            assert_eq!(status(&mut recv18).await, protocol::LIMIT_REACHED);
            release.add_permits(32);
            drop(running);
            stop.send(()).unwrap();
        };
        let (report, ()) = tokio::join!(
            accepted.serve_streams_gated(gate, handler, async {
                stopped.await.unwrap();
            }),
            client_side
        );
        report.expect("serving ends on stop");
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("extra-place wake deadline");
}
