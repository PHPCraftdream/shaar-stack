//! The Easy boundary of the deferred epoch (leaf #960) on the live dialer: an answered punch
//! with exactly [`MIN_EXCHANGE`] of the attempt left defers its epoch, wakes the owner at once,
//! and cannot be re-armed by the next dial while the same discovery is still pending.

use std::time::Duration;

use tokio::time::{Instant, timeout};

use super::*;
use crate::network::signaling::spray::MIN_EXCHANGE;

/// How many spray Offers went out at or after `begin`.
fn sprays(dialer: &mut NativeDialer, begin: Instant) -> usize {
    outgoing(dialer, begin).iter().filter(|sent| sent.0).count()
}

/// An easy round with exactly [`MIN_EXCHANGE`] left defers its epoch: nothing is sprayed, the
/// owner is woken at once and the next dial cannot re-arm the deferral while the same discovery
/// is still pending. No real traffic: the world is Easy, the punch is scripted, the discovery
/// never ends and no record is asked for.
#[tokio::test]
async fn an_easy_round_at_the_exact_exchange_boundary_defers_and_the_next_dial_cannot_rearm() {
    let events = RoleEventLog::new();
    let mut dialer = dialer(&events, Link::Answering).await;
    // The role of this device: Easy, by the world of the case alone.
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("loopback bind");
    let world = TrialWorld::new(Role::Easy, socket, None);
    dialer.resources.set_trial_world(Arc::clone(&world));
    // The dial's one discovery: running, never ending, so no network is contacted.
    dialer
        .spray
        .as_mut()
        .expect("the dialer carries its trial")
        .install_running_discovery();
    tokio::time::pause();
    let begin = Instant::now();
    // Exactly the exchange: one waited tick would be another branch.
    assert!(dialer.dial(begin + MIN_EXCHANGE).await.is_err());
    assert_eq!(
        begin.elapsed(),
        Duration::ZERO,
        "the boundary cost no clock"
    );
    assert_eq!(sprays(&mut dialer, begin), 0, "no spray Offer went out");
    assert!(!world.spent(), "no trial ran beside the dial");
    // The deferral is what the pending discovery timed out into.
    assert_eq!(
        dialer.spray.as_ref().expect("the trial").defer,
        Some(1),
        "the answered Probe of the exact boundary was deferred"
    );
    timeout(Duration::from_secs(1), dialer.ready())
        .await
        .expect("the deferred epoch wakes the owner");
    assert_eq!(begin.elapsed(), Duration::ZERO, "the wake cost no clock");
    // The next dial consumes the deferral; it cannot re-arm while the discovery is pending.
    assert!(dialer.dial(begin + MIN_EXCHANGE).await.is_err());
    assert_eq!(begin.elapsed(), Duration::ZERO, "still nothing was waited");
    assert_eq!(
        sprays(&mut dialer, begin),
        0,
        "still no spray Offer went out"
    );
    assert!(
        dialer.spray.as_ref().expect("the trial").defer.is_none(),
        "the consumed deferral is not re-armed"
    );
    assert!(!world.spent(), "no trial ran in either dial");
    tokio::time::resume();
}
