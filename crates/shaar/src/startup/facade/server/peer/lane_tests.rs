//! The destination lanes of a live Peer: whose runtime they need, how one is replaced, and what
//! an action says when there is no connection.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::runtime::{Builder, Runtime};
use tokio::time::{sleep, timeout};

use super::{Peer, PeerTarget};
use crate::ConnectionActionError as Error;
use crate::identity::PeerKey;
use crate::startup::facade::server::lane::PeerError;
use crate::startup::facade::tests::Flake959Guard;
use crate::startup::facade::tests::direct::{
    WAIT, fresh_identity, key, pong_handler, server_builder, server_builder_for,
};
use crate::startup::facade::{AllowList, RunningServer, SdkError, ServingState, StreamPath};
use crate::{ConnectionState, Identity};

/// A Direct Peer and a Server that admits it.
async fn pair() -> (Peer, RunningServer, PeerTarget) {
    let own = fresh_identity();
    let handler = || pong_handler(Arc::new(AtomicUsize::new(0)));
    let admits = AllowList::new([PeerKey::of(&own)]).unwrap();
    let there = server_builder().allow(admits).handler(handler());
    let there = timeout(WAIT, there.build().unwrap().start());
    let there = there.await.unwrap().unwrap();
    let server = server_builder_for(own).handler(handler()).build().unwrap();
    let peer = timeout(WAIT, Peer::start(server)).await.unwrap().unwrap();
    let target = PeerTarget::direct(there.key(), there.local_addr().unwrap());
    (peer, there, target)
}

async fn opens(peer: &Peer, target: PeerTarget) {
    let opened = timeout(WAIT, peer.connect(target)).await;
    let opened = opened.expect("the open ends in time").expect("a stream");
    assert_eq!(opened.path(), StreamPath::Native);
}

async fn ends(peer: Peer, there: RunningServer) {
    timeout(WAIT, peer.shutdown()).await.unwrap().unwrap();
    timeout(WAIT, there.shutdown()).await.unwrap().unwrap();
}

fn runtime() -> Runtime {
    Builder::new_current_thread().enable_all().build().unwrap()
}

#[test]
fn a_lane_outlives_the_runtime_that_opened_it_first() {
    let _flake = Flake959Guard::new("lanes", || "a lane of a dropped runtime".into());
    let first = runtime();
    let (peer, there, target) = first.block_on(Box::pin(async {
        let (peer, there, target) = pair().await;
        opens(&peer, target).await;
        (peer, there, target)
    }));
    drop(first);
    runtime().block_on(Box::pin(async {
        opens(&peer, target).await;
        assert_eq!(peer.lane_builds(target.key()), 1, "the same lane");
        ends(peer, there).await;
    }));
}

#[tokio::test]
async fn a_lane_whose_task_panicked_is_replaced_at_the_next_open() {
    let _flake = Flake959Guard::new("lanes", || "a panicked lane".into());
    let (peer, there, target) = Box::pin(pair()).await;
    opens(&peer, target).await;
    let lane = Arc::clone(&peer.lanes.lock().unwrap().by_key[&target.key()]);
    lane.panics.store(true, Ordering::SeqCst);
    drop(lane);
    let failed = timeout(WAIT, peer.connect(target)).await.unwrap();
    let error = failed.expect_err("the open of a lane that panicked");
    assert!(
        matches!(error, SdkError::Peer(PeerError::PeerDown)),
        "{error}"
    );
    opens(&peer, target).await;
    assert_eq!(peer.lane_builds(target.key()), 2, "another lane");
    Box::pin(ends(peer, there)).await;
}

#[tokio::test]
async fn waiting_changes_nothing_until_the_server_is_asked_to_stop() {
    let _flake = Flake959Guard::new("lanes", || "a dropped wait".into());
    let (mut peer, there, target) = Box::pin(pair()).await;
    opens(&peer, target).await;
    let control = peer.server_control();
    let waited = timeout(Duration::from_millis(200), peer.wait()).await;
    assert!(waited.is_err(), "a Peer that serves has no end: {waited:?}");
    assert_eq!(control.state(), ServingState::Serving);
    opens(&peer, target).await;
    assert_eq!(peer.lane_builds(target.key()), 1, "the lane went on");
    // The dropped wait holds no lane either: this one is joined and its place is free.
    assert!(peer.forget(target.key()).await.unwrap());
    opens(&peer, target).await;

    control.request_stop();
    timeout(WAIT, peer.wait()).await.unwrap().unwrap();
    assert_eq!(control.state(), ServingState::Stopped);
    timeout(WAIT, there.shutdown()).await.unwrap().unwrap();
}

/// The last part leaves the Client of the lane, which has no session, and the Server of the Peer
/// as the only roles of the case.
#[tokio::test]
async fn the_actions_reach_a_direct_lane_and_name_a_missing_connection() {
    let mut flake = Flake959Guard::new("lanes", || "actions of a Direct lane".into());
    let (peer, there, target) = Box::pin(pair()).await;
    let (own, to) = (peer.key(), target.key());
    let stranger = PeerKey::of(&Identity::generate());
    assert_ne!(stranger, key(2));
    for missing in [stranger, to] {
        assert_eq!(peer.try_direct(missing).await, Err(Error::NotConnected));
        assert_eq!(peer.close(missing, "x").await, Err(Error::NotConnected));
    }
    opens(&peer, target).await;
    flake.mark("live");
    assert_eq!(peer.try_direct(to).await, Err(Error::AlreadyDirect));
    peer.prefer(to, StreamPath::Native).await.unwrap();
    peer.prefer_automatic(to).await.unwrap();
    let standby = peer.prefer(to, StreamPath::YggdrasilStandby).await;
    assert_eq!(standby, Err(Error::UnsupportedPath));

    let remote = there.watch_connection(own);
    peer.close(to, "a direct close").await.unwrap();
    flake.mark("closed");
    let told = async {
        while remote.snapshot().last_close_reason.is_none() {
            sleep(Duration::from_millis(20)).await;
        }
    };
    timeout(WAIT, told).await.expect("the other side is told");
    let seen = remote.snapshot();
    assert_eq!(seen.last_close_reason.as_deref(), Some("a direct close"));
    assert_eq!(seen.state, ConnectionState::Waiting);
    assert_eq!(peer.close(to, "again").await, Err(Error::NotConnected));

    flake.mark("dial of nobody");
    timeout(WAIT, there.shutdown()).await.unwrap().unwrap();
    peer.try_direct(to).await.unwrap();
    // It dials an address that nobody serves; the close ends that dial.
    sleep(Duration::from_millis(100)).await;
    peer.close(to, "no more dials").await.unwrap();
    assert_eq!(peer.close(to, "again").await, Err(Error::NotConnected));

    flake.mark("stop");
    timeout(WAIT, peer.shutdown())
        .await
        .expect("the Peer stops in time")
        .expect("its last role is joined cleanly");
}

/// Turns red if the retry values of a contact end before the dial of its Direct lane, or if a
/// Direct Peer takes a value that cannot act there.
#[tokio::test]
async fn a_direct_lane_dials_with_the_values_of_its_contact() {
    use crate::config::{ConfigError, ValidationKind};
    use crate::startup::facade::tests::direct::{attempts_at, quick_settings};
    let _flake = Flake959Guard::new("dials", || "retry values of a Direct lane".into());
    let inapplicable = |error: SdkError, name: &str| {
        let kind = ValidationKind::NotApplicable;
        matches!(error, SdkError::Config(ConfigError::Validation { field, kind: got }) if field == name && got == kind)
    };
    let server = |settings| {
        let server = server_builder_for(fresh_identity()).connection(settings);
        let handler = pong_handler(Arc::new(AtomicUsize::new(0)));
        server.handler(handler).build().unwrap()
    };
    let refused = Peer::start(server(quick_settings().with_loss_grace_ms(700))).await;
    let refused = refused.expect_err("a Direct Peer has no grace");
    assert!(inapplicable(refused, "connection.loss_grace_ms"));

    let start = Peer::start(server(quick_settings().with_max_attempts(2)));
    let peer = timeout(WAIT, start).await.unwrap().unwrap();
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = PeerTarget::direct(key(9), silent.local_addr().unwrap());
    let retry = crate::ContactRetry::default();
    let refused = peer.set_contact_retry(key(9), Some(retry.with_maintenance_cap_ms(60_000)));
    let refused = refused.expect_err("nothing to maintain");
    assert!(inapplicable(refused, "connection.maintenance_cap_ms"));
    for (own, expected) in [
        (None, 2),
        (Some(retry.with_max_attempts(1)), 1),
        (Some(retry), 2),
    ] {
        peer.set_contact_retry(key(9), own).unwrap();
        let opened = timeout(WAIT, attempts_at(&silent, peer.connect(target)));
        let (opened, attempts) = opened.await.expect("the open ends in time");
        let down = matches!(opened, Err(SdkError::Peer(PeerError::PeerDown)));
        assert!(down, "nobody answers");
        assert_eq!(attempts, expected, "{own:?}");
    }
    timeout(WAIT, peer.shutdown()).await.unwrap().unwrap();
}
