//! A dial beside a record lookup that an earlier attempt left pending. Paused clock, a real
//! endpoint on loopback and the detached resources; the carrier punch link only marks the
//! composition as one with a punch channel: without a relay its phase never runs.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use iroh_base::PublicKey;
use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, timeout};

use super::*;
use crate::identity::Identity;
use crate::native_discovery::runtime::owner::{ResolvedAddresses, RuntimeError};
use crate::path::{Mode, PolicyConfig, StandbyOwner};
use crate::startup::resources::lookup_outcome;
use crate::startup::role::RoleEventLog;

const BUDGET: Duration = Duration::from_secs(3);

type Answer = Result<Vec<SocketAddr>, RuntimeError>;

fn key(seed: u8) -> PublicKey {
    Identity::from_seed([seed; 32]).transport_key().public()
}

/// A lookup that stays pending until the case sends its answer.
fn gated() -> (oneshot::Sender<Answer>, HeldLookup<ResolvedAddresses>) {
    let (release, gate) = oneshot::channel::<Answer>();
    let lookup = HeldLookup::spawn(
        async move {
            match gate.await {
                Ok(answer) => answer.map(ResolvedAddresses::for_tests),
                Err(_) => std::future::pending().await,
            }
        },
        |answer| {
            let listed = answer.as_ref().map_or(0, |found| found.addresses().len());
            lookup_outcome(listed, answer.as_ref().err())
        },
    );
    (release, lookup)
}

async fn dialer(events: &RoleEventLog, punching: bool) -> NativeDialer {
    let endpoint = Arc::new(
        SignaledEndpoint::bind(
            &Identity::from_seed([0xE4; 32]),
            SocketAddr::from(([0, 0, 0, 0], 0)),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            &[],
            crate::network::Limits::default(),
        )
        .await
        .expect("native endpoint binds"),
    );
    let link = punching.then(|| {
        let port = endpoint.punch_port().expect("a punch port");
        punch::CarrierPunch::new(port, &key(0xE5)).expect("a punch link")
    });
    NativeDialer::new(
        endpoint,
        key(0xE5),
        SharedResources::detached_for_tests(),
        Vec::new(),
        None,
        watch::channel(None).0,
        None,
        crate::network::signaling::spray::remember_nodes(&[]),
        Some(events.clone()),
    )
    .with_carrier_punch(link)
}

#[tokio::test]
async fn only_a_punching_attempt_skips_the_wait_for_a_pending_lookup() {
    for (punching, took) in [(true, Duration::ZERO), (false, BUDGET)] {
        let mut dialer = dialer(&RoleEventLog::new(), punching).await;
        let (_release, lookup) = gated();
        dialer.pending_resolve = Some(lookup);
        tokio::time::pause();
        let begin = Instant::now();
        assert!(dialer.dial(begin + BUDGET).await.is_err());
        let elapsed = begin.elapsed();
        // The timer wheel rounds up to a millisecond.
        let late = took + Duration::from_millis(2);
        assert!(elapsed >= took && elapsed < late, "{punching}: {elapsed:?}");
        assert!(dialer.pending_resolve.is_some(), "the lookup is kept");
        tokio::time::resume();
    }
}

#[tokio::test]
async fn only_a_record_with_an_address_that_has_not_failed_makes_the_dialer_ready() {
    let failed = SocketAddr::from(([127, 0, 0, 1], 9));
    let fresh = SocketAddr::from(([127, 0, 0, 1], 10));
    let mut dialer = dialer(&RoleEventLog::new(), true).await;
    dialer.failed = vec![failed];
    tokio::time::pause();
    for answer in [Err(RuntimeError::Closed), Ok(Vec::new()), Ok(vec![failed])] {
        let (release, lookup) = gated();
        dialer.pending_resolve = Some(lookup);
        assert!(release.send(answer).is_ok());
        assert!(
            timeout(Duration::from_secs(30), dialer.ready())
                .await
                .is_err()
        );
    }
    let (release, lookup) = gated();
    dialer.pending_resolve = Some(lookup);
    assert!(
        timeout(Duration::from_secs(1), dialer.ready())
            .await
            .is_err()
    );
    assert!(release.send(Ok(vec![failed, fresh])).is_ok());
    let begin = Instant::now();
    // Twice: the record stays for the dial.
    for _ in 0..2 {
        timeout(Duration::from_secs(1), dialer.ready())
            .await
            .expect("a found record");
    }
    assert_eq!(begin.elapsed(), Duration::ZERO);
}

#[tokio::test]
async fn a_finished_lookup_is_dialed_at_once_and_not_after_the_backoff() {
    // Bound and never read: a candidate that stays silent.
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("loopback bind");
    let address = silent.local_addr().expect("local address");
    let events = RoleEventLog::new();
    let mut dialer = dialer(&events, true).await;
    let (release, lookup) = gated();
    dialer.pending_resolve = Some(lookup);
    let mut owner = StandbyOwner::new(
        dialer,
        MissingYggDialer,
        Mode::Signal,
        PolicyConfig::default(),
    )
    .expect("the default policy is valid");
    tokio::time::pause();
    let begin = Instant::now();
    let answered = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(release.send(Ok(vec![address])).is_ok());
    });
    // The first attempt fails at once and the second is due after 500 ms.
    assert!(
        timeout(Duration::from_millis(200), owner.follow())
            .await
            .is_err()
    );
    answered.await.expect("the answer was sent");
    let traces = events.trace_snapshot();
    let dialed = traces.iter().find(|trace| trace.kind == "candidate");
    let after = dialed.expect("the record was dialed").at - begin;
    assert!(after >= Duration::from_millis(100), "{after:?}");
    assert!(after <= Duration::from_millis(102), "{after:?}");
    tokio::time::resume();
    owner.close().await.expect("the owner closes");
}
