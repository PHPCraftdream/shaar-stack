//! A dial beside a record lookup that an earlier attempt left pending. Paused clock, a real
//! endpoint on loopback, the detached resources and a scripted punch link. A carrier punch
//! link only marks the composition of a pinned relay: without a relay its phase never runs.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use iroh_base::PublicKey;
use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, timeout};

use super::*;
use crate::identity::Identity;
use crate::native_discovery::runtime::owner::{ResolvedAddresses, RuntimeError};
use crate::network::signaling::spray::Role;
use crate::path::{Mode, PolicyConfig, StandbyOwner};
use crate::startup::resources::{TrialWorld, lookup_outcome};
use crate::startup::role::RoleEventLog;
use crate::startup::role::client::route_link::ScriptedLink;
use crate::startup::tests::resources::{Seed, Wide};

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

/// A lookup published at `sequence` that stays pending until the case sends its answer.
fn gated_at(sequence: i64) -> (oneshot::Sender<Answer>, HeldLookup<ResolvedAddresses>) {
    let (release, gate) = oneshot::channel::<Answer>();
    let lookup = HeldLookup::spawn(
        async move {
            match gate.await {
                Ok(answer) => {
                    answer.map(|a| ResolvedAddresses::for_tests_with_sequence(a, sequence))
                }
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

#[derive(Clone, Copy, Debug, PartialEq)]
enum Link {
    None,
    Carrier,
    Silent,
    Answering,
}

async fn dialer_with_hints(
    events: &RoleEventLog,
    link: Link,
    hints: Vec<SocketAddr>,
) -> NativeDialer {
    dialer_with_keys(events, link, hints, [0xE4; 32], key(0xE5)).await
}

async fn dialer_with_keys(
    events: &RoleEventLog,
    link: Link,
    hints: Vec<SocketAddr>,
    local: [u8; 32],
    peer: PublicKey,
) -> NativeDialer {
    let endpoint = Arc::new(
        SignaledEndpoint::bind(
            &Identity::from_seed(local),
            SocketAddr::from(([0, 0, 0, 0], 0)),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            &[],
            crate::network::Limits::default(),
        )
        .await
        .expect("native endpoint binds"),
    );
    let carrier = (link == Link::Carrier).then(|| {
        let port = endpoint.punch_port().expect("a punch port");
        punch::CarrierPunch::new(port, &peer).expect("a punch link")
    });
    let mut dialer = NativeDialer::new(
        endpoint,
        peer,
        SharedResources::detached_for_tests(),
        hints,
        None,
        watch::channel(None).0,
        None,
        crate::network::signaling::spray::remember_nodes(&[]),
        Some(events.clone()),
    )
    .with_carrier_punch(carrier);
    if matches!(link, Link::Silent | Link::Answering) {
        let scripted = ScriptedLink::new(link == Link::Answering);
        dialer.punch = Some(DialLink::Scripted(scripted));
    }
    dialer
}

async fn dialer(events: &RoleEventLog, link: Link) -> NativeDialer {
    dialer_with_hints(events, link, Vec::new()).await
}

/// The timer wheel rounds up to a millisecond at each step.
fn assert_at(elapsed: Duration, expected: Duration) {
    let late = expected + Duration::from_millis(5);
    assert!(elapsed >= expected && elapsed < late, "{elapsed:?}");
}

/// One attempt of 3 s beside a lookup that stays pending.
async fn pending_dial(mut dialer: NativeDialer) -> (Duration, NativeDialer) {
    let (release, lookup) = gated();
    dialer.pending_resolve = Some(lookup);
    tokio::time::pause();
    let begin = Instant::now();
    assert!(dialer.dial(begin + BUDGET).await.is_err());
    let elapsed = begin.elapsed();
    assert!(dialer.pending_resolve.is_some(), "the lookup is kept");
    tokio::time::resume();
    drop(release);
    (elapsed, dialer)
}

/// Only an own punch link moves the wait from the front of the attempt to its end: a silent
/// punch takes 1.5 s and the wait adds 1 s. A pinned relay keeps the 1 s front wait, and
/// without a punch channel the lookup has the whole attempt.
#[tokio::test]
async fn the_wait_for_a_pending_lookup_follows_the_punch_of_an_own_link_only() {
    for (link, took) in [
        (Link::Silent, Duration::from_millis(2500)),
        (Link::Carrier, Duration::from_secs(1)),
        (Link::None, BUDGET),
    ] {
        let events = RoleEventLog::new();
        let (elapsed, _) = pending_dial(dialer(&events, link).await).await;
        assert_at(elapsed, took);
        let traces = events.trace_snapshot();
        let at = |kind| traces.iter().find(|trace| trace.kind == kind);
        if let Some(punch) = at("punch-entry") {
            let entry = at("resolve-entry").expect("the lookup step");
            assert_eq!(punch.at, entry.at, "no wait before the punch");
        }
    }
}

/// An answered punch ends at once. Without a trial the attempt still waits its second; a
/// started trial is not waited beside.
#[tokio::test]
async fn a_started_trial_is_not_waited_beside() {
    for offered in [false, true] {
        let dialer = dialer(&RoleEventLog::new(), Link::Answering).await;
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("loopback bind");
        let world = TrialWorld::new(Role::Hard, socket, None);
        if offered {
            dialer.resources.set_trial_world(Arc::clone(&world));
        }
        let (elapsed, _dialer) = pending_dial(dialer).await;
        let took = Duration::from_secs(u64::from(!offered));
        assert_at(elapsed, took);
        if offered {
            timeout(Duration::from_secs(5), world.started.notified())
                .await
                .expect("the trial runs");
        }
    }
}

/// A stop does not wait for the trial of an own dialer: its close aborts and joins it.
#[tokio::test]
async fn the_close_of_a_dialer_ends_its_running_trial() {
    let dialer = dialer(&RoleEventLog::new(), Link::Answering).await;
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("loopback bind");
    // A trial that never ends by itself.
    let world = TrialWorld::new(Role::Hard, socket, None);
    dialer.resources.set_trial_world(Arc::clone(&world));
    let (_, mut dialer) = pending_dial(dialer).await;
    timeout(Duration::from_secs(5), world.started.notified())
        .await
        .expect("the trial runs");
    assert!(!world.hard.is_free());
    timeout(Duration::from_secs(1), dialer.close())
        .await
        .expect("the close is prompt")
        .expect("the dialer closes");
    assert!(world.hard.is_free(), "the trial and its right are gone");
}

/// A record that arrives during the punch or the wait after it is dialed in that attempt. With
/// less than a candidate slice left, the failure does not count against the record.
#[tokio::test]
async fn a_record_that_arrives_in_an_attempt_is_dialed_in_it() {
    // Bound and never read: a candidate that stays silent.
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("loopback bind");
    let address = silent.local_addr().expect("local address");
    // The answer, the dial of it, whether the dial counts and whether a prior attempt has
    // already failed the address at sequence 2 (the retry record arrives at sequence 3).
    for (answer, dialed, counts, retry) in [
        (100, 1500, true, false),
        (1800, 1800, true, false),
        (2400, 2400, false, false),
        (1800, 1800, true, true),
    ] {
        let events = RoleEventLog::new();
        let mut dialer = dialer(&events, Link::Silent).await;
        tokio::time::pause();
        let (release, lookup) = if retry {
            // The failed record of the earlier attempt.
            dialer.pending_resolve = Some(HeldLookup::spawn(
                async move { Ok(ResolvedAddresses::for_tests_with_sequence(vec![address], 2)) },
                |_| ("found".to_owned(), 1),
            ));
            timeout(BUDGET, dialer.ready())
                .await
                .expect("the failed record");
            dialer
                .resolve_candidates(Instant::now() + BUDGET)
                .await
                .expect("record");
            dialer.candidates.clear();
            dialer.failed.push(address);
            gated_at(3)
        } else {
            gated()
        };
        dialer.pending_resolve = Some(lookup);
        let begin = Instant::now();
        let answered = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(answer)).await;
            assert!(release.send(Ok(vec![address])).is_ok());
        });
        assert!(dialer.dial(begin + BUDGET).await.is_err());
        answered.await.expect("the answer was sent");
        let traces = events.trace_snapshot();
        let candidate = traces.iter().find(|trace| trace.kind == "candidate");
        let at = candidate.expect("the record was dialed").at - begin;
        assert_at(at, Duration::from_millis(dialed));
        let (kept, failed) = if counts {
            (vec![], vec![address])
        } else {
            (vec![address], vec![])
        };
        assert_eq!((&dialer.candidates, &dialer.failed), (&kept, &failed));
        assert!(dialer.pending_resolve.is_none(), "the record is collected");
        tokio::time::resume();
    }
}

#[tokio::test]
async fn newer_pending_record_for_a_failed_address_gets_a_real_dial_attempt() {
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("loopback bind");
    let address = silent.local_addr().expect("local address");
    let events = RoleEventLog::new();
    let local = Wide(0xE4, 0x71).bytes();
    let peer_seed = Wide(0xE5, 0x71).bytes();
    let peer = Identity::from_seed(peer_seed).transport_key().public();
    let mut dialer = dialer_with_keys(&events, Link::Silent, Vec::new(), local, peer).await;
    dialer.failed = vec![address];
    dialer.failed_sequence = Some(1);
    let (release, gate) = oneshot::channel::<Result<ResolvedAddresses, RuntimeError>>();
    let lookup = HeldLookup::spawn(
        async move {
            match gate.await {
                Ok(answer) => answer,
                Err(_) => std::future::pending().await,
            }
        },
        |answer| {
            let listed = answer.as_ref().map_or(0, |found| found.addresses().len());
            lookup_outcome(listed, answer.as_ref().err())
        },
    );
    dialer.pending_resolve = Some(lookup);

    tokio::time::pause();
    let begin = Instant::now();
    let answered = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1800)).await;
        assert!(
            release
                .send(Ok(ResolvedAddresses::for_tests_with_sequence(
                    vec![address],
                    2
                )))
                .is_ok()
        );
    });
    assert!(dialer.dial(begin + BUDGET).await.is_err());
    answered.await.expect("the answer was sent");

    let traces = events.trace_snapshot();
    let candidate = traces
        .iter()
        .find(|trace| trace.kind == "candidate")
        .expect("the newer record reaches the actual direct candidate attempt");
    assert_at(candidate.at - begin, Duration::from_millis(1800));
    assert_eq!(dialer.failed, vec![address]);
    assert_eq!(dialer.failed_sequence, Some(2));
    assert!(dialer.pending_resolve.is_none());
    tokio::time::resume();
}

#[tokio::test]
async fn only_a_record_with_an_address_that_has_not_failed_makes_the_dialer_ready() {
    let failed = SocketAddr::from(([127, 0, 0, 1], 9));
    let fresh = SocketAddr::from(([127, 0, 0, 1], 10));
    let mut dialer = dialer(&RoleEventLog::new(), Link::None).await;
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
async fn newer_record_reopens_a_failed_address() {
    let address = SocketAddr::from(([127, 0, 0, 1], 9));
    let local = Wide(0xE4, 0x72).bytes();
    let peer = Identity::from_seed(Wide(0xE5, 0x72).bytes())
        .transport_key()
        .public();
    let events = RoleEventLog::new();
    let mut dialer = dialer_with_keys(&events, Link::None, vec![address], local, peer).await;
    tokio::time::pause();
    let other = SocketAddr::from(([127, 0, 0, 1], 10));
    dialer.candidates.clear();
    let mut attempts = Vec::new();
    let records = [(2, address), (1, other), (2, address), (3, address)];
    for (index, (sequence, published)) in records.into_iter().enumerate() {
        dialer.pending_resolve = Some(HeldLookup::spawn(
            async move {
                Ok(ResolvedAddresses::for_tests_with_sequence(
                    vec![published],
                    sequence,
                ))
            },
            |_| ("found".to_owned(), 1),
        ));
        if index == 2 {
            assert!(timeout(BUDGET, dialer.ready()).await.is_err());
        }
        if index == 3 {
            assert!(timeout(BUDGET, dialer.ready()).await.is_ok());
        }
        dialer
            .resolve_candidates(Instant::now() + BUDGET)
            .await
            .expect("record");
        let result = crate::startup::role::client::candidates::dial_candidate_list(
            &mut dialer.candidates,
            &mut dialer.failed,
            Instant::now() + BUDGET,
            None,
            |candidate| {
                attempts.push((sequence, candidate));
                async move {
                    if sequence < 3 {
                        std::future::pending().await
                    } else {
                        Ok(candidate)
                    }
                }
            },
        )
        .await
        .expect("direct phase");
        assert_eq!(result, (index == 3).then_some(address));
        assert_eq!(attempts.len(), [1, 2, 2, 3][index]);
    }
    assert_eq!(attempts, [(2, address), (1, other), (3, address)]);
    dialer.failed = vec![address];
    dialer.punch_cut = true;
    dialer.refresh_after_loss = false;
    crate::path::Dialer::new_round(&mut dialer);
    assert!(!dialer.punch_cut);
    assert!(dialer.refresh_after_loss);
    assert!(dialer.failed.is_empty());
    let result = crate::startup::role::client::candidates::dial_candidate_list(
        &mut dialer.candidates,
        &mut dialer.failed,
        Instant::now() + BUDGET,
        None,
        |candidate| async move { Ok(candidate) },
    )
    .await
    .expect("direct phase");
    assert_eq!(result, Some(address));
    tokio::time::resume();
}

/// A denied dial returns before it collects the record, so the record must not wake the owner:
/// attempts would follow each other with no backoff.
#[tokio::test]
async fn a_denied_dialer_is_not_ready_for_a_stored_record() {
    let mut dialer = dialer(&RoleEventLog::new(), Link::None).await;
    let (release, lookup) = gated();
    dialer.pending_resolve = Some(lookup);
    tokio::time::pause();
    let address = SocketAddr::from(([127, 0, 0, 1], 10));
    assert!(release.send(Ok(vec![address])).is_ok());
    timeout(Duration::from_secs(1), dialer.ready())
        .await
        .expect("a found record");
    dialer
        .denial
        .note(crate::network::NetworkError::AccessDenied);
    assert!(
        timeout(Duration::from_secs(30), dialer.ready())
            .await
            .is_err()
    );
    assert!(dialer.dial(Instant::now() + BUDGET).await.is_err());
    assert!(dialer.pending_resolve.is_some(), "nothing collected it");
}

#[tokio::test]
async fn a_finished_lookup_is_dialed_at_once_and_not_after_the_backoff() {
    // Bound and never read: a candidate that stays silent.
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("loopback bind");
    let address = silent.local_addr().expect("local address");
    let events = RoleEventLog::new();
    let mut dialer = dialer(&events, Link::Answering).await;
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
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(release.send(Ok(vec![address])).is_ok());
    });
    // The first attempt fails after its 1 s wait and the second is due 500 ms later.
    assert!(
        timeout(Duration::from_millis(1200), owner.follow())
            .await
            .is_err()
    );
    answered.await.expect("the answer was sent");
    let traces = events.trace_snapshot();
    let dialed = traces.iter().find(|trace| trace.kind == "candidate");
    let after = dialed.expect("the record was dialed").at - begin;
    assert_at(after, Duration::from_millis(1100));
    tokio::time::resume();
    owner.close().await.expect("the owner closes");
}
