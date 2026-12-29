//! Live actions on an installed standby lane, including the remote view of a close.

use super::{
    Duration, Fallback, Peer, PeerTarget, Probe, SdkError, StreamPath, WAIT, assert_reply,
    bootstrap_loopback, composed_server_in, empty_server, exchange, key, start_recording, stop,
    timeout, transit_seed, unrecorded,
};
use crate::ConnectionActionError as Error;
use crate::startup::facade::tests::Flake959Guard;

/// Keeps the original explicit recovery action as a regression.
#[tokio::test]
async fn the_view_of_a_client_follows_a_cut_from_direct_to_standby() {
    Box::pin(super::client_returns_from_standby(true)).await;
}

/// Returns automatically after the direct path is restored while standby remains active.
#[tokio::test]
async fn a_client_returns_automatically_from_standby() {
    Box::pin(super::client_returns_from_standby(false)).await;
}

/// A maintenance dial may already own the native slot. Only acceptance counts.
pub(super) async fn accepted_direct<F>(request: impl Fn() -> F)
where
    F: std::future::Future<Output = Result<(), Error>>,
{
    timeout(WAIT * 4, async {
        loop {
            match request().await {
                Ok(()) => return,
                Err(Error::Busy) => tokio::time::sleep(Duration::from_millis(50)).await,
                Err(error) => panic!("direct attempt refused: {error:?}"),
            }
        }
    })
    .await
    .expect("a direct attempt is accepted while on standby");
}

#[tokio::test]
async fn key_only_actions_select_new_streams_and_deliver_the_close_reason() {
    const A: u8 = 248;
    const B: u8 = 249;
    const REASON: &str = "leaving the live lane";
    let mut flake = Flake959Guard::new("setup", || "key-only actions: 248 to 249".into());
    let mut pair = unrecorded(A, B, 85).await;
    let destination = key(B);
    let a = &pair.a;
    flake.mark("standby_open");
    let opened = timeout(WAIT, a.connect(PeerTarget::by_key(destination)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(opened.path(), StreamPath::YggdrasilStandby);
    assert_reply(&exchange(opened, b"first").await, key(A), b"first");
    let mut paths = a.watch_path(destination).expect("installed key-only lane");
    let remote = pair.b.watch_connection(key(A));
    assert!(remote.snapshot().is_open());
    assert_eq!(remote.snapshot().last_close_reason, None);

    flake.mark("try_direct");
    let misses = std::cell::Cell::new(0);
    tokio::select! {
        () = accepted_direct(|| a.try_direct(destination)) => {}
        _ = empty_server(&mut pair.bootstrap, destination.as_bytes(), &misses) => unreachable!(),
    }
    flake.mark("native_recovery");
    timeout(WAIT * 4, async {
        tokio::select! {
            result = paths.wait_for(|p| *p == Some(StreamPath::Native)) => drop(result.unwrap()),
            _ = pair.bootstrap.serve_record(&pair.record) => unreachable!(),
        }
    })
    .await
    .expect("the record restores native on the installed lane");

    for expected in [StreamPath::YggdrasilStandby, StreamPath::Native] {
        timeout(WAIT, async {
            if expected == StreamPath::YggdrasilStandby {
                flake.mark("prefer_standby");
                a.prefer(destination, expected).await.unwrap();
            } else {
                flake.mark("prefer_automatic");
                a.prefer_automatic(destination).await.unwrap();
            }
            drop(paths.wait_for(|p| *p == Some(expected)).await.unwrap());
            let next = a.connect(PeerTarget::by_key(destination)).await.unwrap();
            assert_eq!(next.path(), expected);
            assert_eq!(a.connection_snapshot(destination).path, Some(expected));
            assert_reply(&exchange(next, b"selected").await, key(A), b"selected");
        })
        .await
        .expect("the selected path serves the next stream");
    }
    assert_eq!(a.lane_builds(destination), 1);

    flake.mark("remote_close");
    timeout(WAIT, async {
        a.close(destination, REASON).await.unwrap();
        loop {
            let snapshot = remote.snapshot();
            if let Some(reason) = snapshot.last_close_reason.as_deref() {
                assert_eq!(reason, REASON);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("B observes the close text sent by A");

    flake.mark("post_end");
    stop(&mut pair.a).await;
    let a = &pair.a;
    timeout(WAIT, async {
        assert_eq!(a.try_direct(destination).await, Err(Error::Ended));
        assert_eq!(
            a.prefer(destination, StreamPath::Native).await,
            Err(Error::Ended)
        );
        assert_eq!(a.prefer_automatic(destination).await, Err(Error::Ended));
        assert_eq!(a.close(destination, "late").await, Err(Error::Ended));
    })
    .await
    .expect("all actions return after the Peer ends");
    stop(&mut pair.b).await;
    timeout(WAIT, pair.transit.close()).await.unwrap().unwrap();
}

/// Turns red if a lane is built without the values of its contact, if a forgotten contact
/// keeps them, or if the interruption budget is not checked for a contact without access.
#[tokio::test]
async fn the_next_lane_of_a_contact_is_built_with_its_retry_values() {
    const A: u8 = 234;
    const B: u8 = 235;
    let mut flake = Flake959Guard::new("setup", || "retry values: 234 to 235".into());
    let mut pair = unrecorded(A, B, 87).await;
    let a = &pair.a;
    let destination = key(B);
    let role = a.connection.policy();
    let retry = crate::ContactRetry {
        loss_grace_ms: 1_000,
        retry_base_ms: 600,
        retry_cap_ms: 3_000,
        maintenance_cap_ms: 30_000,
        max_attempts: 4,
    };
    let own = crate::path::PolicyConfig {
        loss_grace: 1_000,
        backoff_base: 600,
        backoff_cap: 3_000,
        maintenance_cap: 30_000,
        max_attempts: 4,
        ..role
    };
    let over_budget = crate::ContactRetry {
        loss_grace_ms: 3_000,
        ..retry
    };
    let refused = a.set_contact_retry(key(233), Some(over_budget));
    assert!(
        matches!(
            refused,
            Err(SdkError::Network(
                crate::network::NetworkError::InvalidConnectionSetting {
                    field: "connection.slow_failover"
                }
            ))
        ),
        "{refused:?}"
    );

    a.set_contact_retry(destination, Some(retry)).unwrap();
    for (phase, expected) in [("own_values", own), ("role_values", role)] {
        flake.mark(phase);
        let opened = timeout(WAIT, a.connect(PeerTarget::by_key(destination)))
            .await
            .expect("the open ends in time")
            .expect("the standby serves the open");
        assert_reply(&exchange(opened, b"values").await, key(A), b"values");
        assert_eq!(a.lane_policy(destination), Some(expected), "{phase}");
        assert!(timeout(WAIT, a.forget(destination)).await.unwrap().unwrap());
    }

    flake.mark("shutdown");
    stop(&mut pair.a).await;
    stop(&mut pair.b).await;
    timeout(WAIT, pair.transit.close()).await.unwrap().unwrap();
}

/// The watch of a lane that has gone ends closed, on none.
pub(super) async fn closed_on_none(mut paths: tokio::sync::watch::Receiver<Option<StreamPath>>) {
    let drained = async {
        while paths.changed().await.is_ok() {}
        *paths.borrow()
    };
    let last = timeout(WAIT, drained).await.expect("the watch closes");
    assert_eq!(last, None);
}

/// Turns red if a close leaves an open waiting for its record, tries it again or keeps its place.
#[tokio::test]
async fn a_close_ends_the_opens_that_wait_for_a_record_and_a_later_open_is_served() {
    const A: u8 = 250;
    const B: u8 = 251;
    const NEXT: u8 = 252;
    let mut flake = Flake959Guard::new("setup", || "close of waiting opens: 250 to 251".into());
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) =
        super::super::super::local_transit_listener_seed(transit_seed(86)).await;
    let (b_probe, mut served) = Probe::new(None);
    // B does not admit A yet: no path answers it.
    let b_server = composed_server_in(
        Fallback::Standby,
        B,
        vec![key(NEXT)],
        b_probe,
        bootstrap_address,
        transit_port,
    );
    let (mut b, record, _) = start_recording(b_server, &mut bootstrap).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let a_server = composed_server_in(
        Fallback::Standby,
        A,
        vec![key(B)],
        a_probe,
        bootstrap_address,
        transit_port,
    );
    let mut a = timeout(WAIT, Peer::start_with_limit(a_server, 1))
        .await
        .expect("A starts in time")
        .expect("A starts");
    let destination = key(B);

    flake.mark("waiting_opens");
    // The bootstrap is silent: one open runs beside its lookup and one waits behind it. A third
    // is queued too, but its caller is not polled again until the close has been answered and the
    // lane had time to take it: it must not dial for a contact that is closed.
    let mut slow = Box::pin(a.connect(PeerTarget::by_key(destination)));
    let closed = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(futures::poll!(slow.as_mut()).is_pending());
        tokio::time::sleep(Duration::from_secs(1)).await;
        a.close(destination, "not now").await
    };
    let ended = timeout(WAIT, async {
        tokio::join!(
            a.connect(PeerTarget::by_key(destination)),
            a.connect(PeerTarget::by_key(destination)),
            closed,
        )
    })
    .await
    .expect("the opens end with the close");
    assert!(
        matches!(
            ended,
            (Err(SdkError::Closed), Err(SdkError::Closed), Ok(()))
        ),
        "{ended:?}"
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    let slow = timeout(WAIT, slow).await.expect("the slow caller ends");
    assert!(matches!(slow, Err(SdkError::Closed)), "{slow:?}");
    flake.mark("place_free");
    timeout(WAIT, async {
        while a.reserve_destination(key(NEXT)).is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the place is free again");
    assert!(served.try_recv().is_err(), "nothing reached B");
    a.forget(key(NEXT)).await.expect("the reserved place goes");

    flake.mark("later_open");
    b.server_control().allow_key(key(A)).expect("B admits A");
    let opened = timeout(WAIT * 4, async {
        tokio::select! {
            opened = a.connect(PeerTarget::by_key(destination)) => opened,
            _ = bootstrap.serve_record(&record) => unreachable!("serves until resolved"),
        }
    })
    .await
    .expect("the later open resolves in time")
    .expect("the later open is served");
    assert_reply(&exchange(opened, b"later").await, key(A), b"later");

    stop(&mut a).await;
    stop(&mut b).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}
