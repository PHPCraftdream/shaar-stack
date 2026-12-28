//! Learned peer ownership across replacement, cancellation and shutdown.

use std::time::Duration;

use crate::test_support::{BUDGET, config, reserve_port, start_listener};
use crate::{YggBridge, YggError, YggTransport};

pub(super) async fn close_transport(bridge: &YggBridge) {
    tokio::time::timeout(BUDGET, bridge.shared.close_transport())
        .await
        .expect("cleanup deadline")
        .expect("cleanup succeeds");
}

const PROBE: &[u8] = b"probe";

async fn wait_for_path(sender: &YggTransport, receiver: &YggTransport) {
    let key = receiver.public_key();
    let mut buffer = vec![0u8; receiver.mtu() + 1];
    let deadline = tokio::time::Instant::now() + BUDGET;
    let mut attempts = 0;
    loop {
        attempts += 1;
        let sent = tokio::time::timeout(Duration::from_secs(1), sender.send_to(&key, PROBE)).await;
        let read = tokio::time::timeout(Duration::from_secs(1), receiver.recv(&mut buffer)).await;
        if matches!(read, Ok(Ok(_))) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "probe timeout: attempts={attempts}, sent={}, send_timeout={}, receive_timeout={}",
            matches!(sent, Ok(Ok(()))),
            sent.is_err(),
            read.is_err()
        );
    }
}

#[derive(Default)]
struct RemovalObservations {
    added: Option<(usize, usize)>,
    delivered: bool,
    omitted: Option<(usize, usize)>,
}

impl Drop for RemovalObservations {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "record removal: added={:?}, delivered={}, omitted={:?}",
                self.added, self.delivered, self.omitted
            );
        }
    }
}

#[tokio::test]
async fn record_peer_reconciliation_removes_an_omitted_peer() {
    let mut observed = RemovalObservations::default();
    let (listener, port) = start_listener(0x95).await;
    let configured = format!("tcp://127.0.0.1:{}", reserve_port());
    let dialer = YggTransport::start(config(0x96, vec![], vec![configured.clone()]))
        .await
        .expect("dialer starts");
    let dialer = YggBridge::new(dialer, []);
    let peer_uri = format!("tcp://127.0.0.1:{port}");

    dialer
        .reconcile_record_peers(
            &[peer_uri.clone(), configured.clone()],
            listener.public_key(),
        )
        .await
        .expect("record peer is added");
    observed.added = Some(dialer.peer_counts().await);
    assert_eq!(observed.added, Some((1, 1)), "after addition");
    wait_for_path(&dialer.shared.transport, &listener).await;
    observed.delivered = true;
    let key: String = listener
        .public_key()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let stored_uri = format!("{peer_uri}?maxbackoff=60&key={key}");
    assert!(
        dialer.shared.transport.has_peer(&stored_uri).await,
        "added record peer is present"
    );

    dialer
        .reconcile_record_peers(&[], listener.public_key())
        .await
        .expect("omission removes the record peer");
    observed.omitted = Some(dialer.peer_counts().await);
    assert_eq!(observed.omitted, Some((1, 0)), "after omission");
    assert!(
        !dialer.shared.transport.has_peer(&stored_uri).await,
        "omitted record peer is absent"
    );
    let configured = shaar_ygg_core::bounded_peer_uri(&configured);
    assert!(dialer.shared.transport.has_peer(&configured).await);

    dialer.close().await.expect("dialer closes");
    listener.close().await.expect("listener closes");
}

struct PendingUpdate<F>(F);

async fn paused_update(
    node: &YggBridge,
) -> PendingUpdate<impl Future<Output = Result<(), YggError>> + '_> {
    let pause = &node.shared.record_peers.pause;
    pause.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut update = Box::pin(async move {
        node.reconcile_record_peers(&["tcp://127.0.0.1:1".into()], [1; 32])
            .await
    });
    tokio::select! {
        result = &mut update => panic!("finished before pause: {result:?}"),
        () = pause.entered.notified() => {}
    }
    assert_eq!(node.peer_counts().await, (0, 1), "paused after insertion");
    PendingUpdate(update)
}

#[tokio::test]
async fn cancellation_after_insertion_allows_the_next_record_to_remove_it() {
    tokio::time::timeout(BUDGET, async {
        let node = YggTransport::start(config(0x93, vec![], vec![]))
            .await
            .expect("node starts");
        let node = YggBridge::new(node, []);
        drop(paused_update(&node).await);
        node.shared.record_peers.pause.resume.notify_one();
        assert_eq!(node.reconcile_record_peers(&[], [1; 32]).await, Ok(()));
        assert_eq!(node.peer_counts().await, (0, 0), "after repair");
        node.close().await.expect("node closes");
    })
    .await
    .expect("repair exceeded budget");
}

#[tokio::test]
async fn shutdown_interrupts_a_paused_update_with_a_full_mailbox() {
    tokio::time::timeout(BUDGET, async {
        let node = YggTransport::start(config(0x94, vec![], vec![]))
            .await
            .expect("node starts");
        let node = YggBridge::new(node, []);
        let PendingUpdate(active) = paused_update(&node).await;
        let queued = node.reconcile_record_peers(&[], [1; 32]);
        tokio::pin!(queued);
        tokio::select! {
            biased;
            result = &mut queued => panic!("unexpected queued result: {result:?}"),
            () = std::future::ready(()) => {}
        }
        // Never release the pause. Shutdown must not queue behind either update.
        node.close().await.expect("node closes");
        assert_eq!(active.await, Err(YggError::Closed));
        assert_eq!(queued.await, Err(YggError::Closed));
        assert_eq!(
            node.reconcile_record_peers(&[], [1; 32]).await,
            Err(YggError::Closed)
        );
    })
    .await
    .expect("shutdown or pending replies exceeded budget");
}
