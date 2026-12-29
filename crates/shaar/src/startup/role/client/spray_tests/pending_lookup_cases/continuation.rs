//! Continuation of the paused-lookup cases (leaf #960): the release of a gated record during
//! the last answered punch under a one-attempt owner, the refusal of a deferred Offer's
//! admission, and the lane's book keeping a short Probe from expediting the next dial.

use std::time::Duration;

use tokio::time::{Instant, timeout};

use super::*;
use crate::identity::{Identity, PeerKey};
use crate::network::{AdmissionGate, Allowlist};
use crate::path::StandbyError;
use crate::startup::role::client::route_link::{LaneOffers, LaneTrials};
use crate::startup::role::client::spray::{Real, SprayDial};
use crate::startup::role::server_close::TrialBook;

/// The peer of the dialer (`dialer_with_hints` peers with `key(0xE5)`), as the trial's
/// bounds name it.
fn peer_bytes() -> [u8; 32] {
    *key(0xE5).as_bytes()
}

/// The same peer as a [`PeerKey`], for the lane's member allowlist.
fn peer_key() -> PeerKey {
    PeerKey::of(&Identity::from_seed([0xE5; 32]))
}

/// The first trace of one kind, with its stamp.
fn first_trace(events: &RoleEventLog, kind: &str) -> Option<crate::startup::role::RoleTrace> {
    events
        .trace_snapshot()
        .into_iter()
        .find(|trace| trace.kind == kind)
}

/// How many spray Offers went out at or after `begin`.
fn sprays(dialer: &mut NativeDialer, begin: Instant) -> usize {
    outgoing(dialer, begin).iter().filter(|sent| sent.0).count()
}

/// Delays the scripted link's reply: the delayed answer provides the centre for a real scan.
fn delay_the_answer(dialer: &mut NativeDialer) {
    match dialer.punch.as_mut().expect("the scripted punch") {
        DialLink::Scripted(script) => script.delay = Some(ANSWER_DELAY),
        _ => panic!("the scripted punch"),
    }
}

/// A one-attempt owner over `dialer` whose single attempt is two seconds: the answered
/// Probe of a delayed punch defers, for it leaves under [`MIN_EXCHANGE`].
fn one_two_second_attempt(dialer: NativeDialer) -> StandbyOwner<NativeDialer, MissingYggDialer> {
    StandbyOwner::new(
        dialer,
        MissingYggDialer,
        Mode::Signal,
        PolicyConfig {
            attempt_timeout: 2000,
            max_attempts: 1,
            ..Default::default()
        },
    )
    .expect("the tuned policy is valid")
}

/// The release of the gated record during the last answered punch (the scan that follows
/// the delayed Answer) is dialed in that same attempt, before the single attempt is spent:
/// even though the short Probe only deferred its epoch, the `candidate` trace exists when
/// the owner exhausts, no spray went out and no trial started.
#[tokio::test]
async fn the_record_released_in_the_last_answered_punch_is_dialed_before_exhaustion() {
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("loopback bind");
    let address = silent.local_addr().expect("local address");
    let events = RoleEventLog::new();
    let mut dialer = dialer(&events, Link::Answering).await;
    delay_the_answer(&mut dialer);
    let world = hard_world(&dialer).await;
    let (release, lookup) = gated();
    dialer.pending_resolve = Some(lookup);
    let mut owner = one_two_second_attempt(dialer);
    tokio::time::pause();
    let begin = Instant::now();
    // The punch copy lands at 500 ms, the delayed Answer at 810 ms centres the real scan
    // running past 1080 ms; the record arrives at 900 ms, inside it.
    let answered = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert!(release.send(Ok(vec![address])).is_ok());
    });
    let outcome = timeout(Duration::from_secs(30), owner.follow())
        .await
        .expect("the single attempt ends in real time");
    answered.await.expect("the answer was sent");
    assert_eq!(
        outcome,
        Err(StandbyError::Exhausted),
        "one attempt, no fallback, and the budget is spent"
    );
    let spent = begin.elapsed();
    let candidate = first_trace(&events, "candidate").expect("the record was dialed");
    assert_at(
        candidate.at - begin,
        Duration::from_millis(500) + ANSWER_DELAY + SCAN,
    );
    assert!(
        candidate.at - begin < spent,
        "the record was dialed inside the spent attempt"
    );
    // The short Probe stayed deferred: no trial started beside the exhaustion.
    timeout(Duration::from_secs(1), world.started.notified())
        .await
        .expect_err("the deferred Offer started no trial");
    owner.close().await.expect("the owner closes");
    tokio::time::resume();
}

/// The record arrives after the scan of the last permitted punch, while the deferred
/// attempt still waits for it: the wait stands and the record is dialed.
#[tokio::test]
async fn the_record_released_after_the_scan_is_still_waited_for_and_dialed() {
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("loopback bind");
    let address = silent.local_addr().expect("local address");
    let events = RoleEventLog::new();
    let mut dialer = dialer(&events, Link::Answering).await;
    delay_the_answer(&mut dialer);
    let _world = hard_world(&dialer).await;
    let (release, lookup) = gated();
    dialer.pending_resolve = Some(lookup);
    let mut owner = one_two_second_attempt(dialer);
    tokio::time::pause();
    let begin = Instant::now();
    let answered = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1300)).await;
        assert!(release.send(Ok(vec![address])).is_ok());
    });
    let outcome = timeout(Duration::from_secs(30), owner.follow())
        .await
        .expect("the single attempt ends in real time");
    answered.await.expect("the answer was sent");
    assert_eq!(outcome, Err(StandbyError::Exhausted));
    let candidate = first_trace(&events, "candidate").expect("the record was dialed");
    assert_at(candidate.at - begin, Duration::from_millis(1300));
    owner.close().await.expect("the owner closes");
    tokio::time::resume();
}

/// The deferred Offer goes out and its trial starts: a record that has arrived by then is
/// dialed in that same attempt, which may be the last one.
#[tokio::test]
async fn a_started_deferred_trial_does_not_leave_an_arrived_record_undialed() {
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("loopback bind");
    let address = silent.local_addr().expect("local address");
    let events = RoleEventLog::new();
    let mut dialer = dialer(&events, Link::Answering).await;
    let world = hard_world(&dialer).await;
    let (release, lookup) = gated();
    dialer.pending_resolve = Some(lookup);
    tokio::time::pause();
    let begin = Instant::now();
    assert!(
        dialer
            .dial(begin + Duration::from_millis(800))
            .await
            .is_err()
    );
    assert!(first_trace(&events, "candidate").is_none(), "no record yet");
    assert!(release.send(Ok(vec![address])).is_ok());
    // The held lookup is its own task: let it take the answer before the next dial.
    tokio::time::sleep(Duration::from_millis(10)).await;
    let next = Instant::now() + Duration::from_secs(3);
    assert!(dialer.dial(next).await.is_err(), "the address is silent");
    timeout(Duration::from_secs(1), world.started.notified())
        .await
        .expect("the deferred Offer started its trial");
    assert!(
        first_trace(&events, "candidate").is_some(),
        "the arrived record was dialed"
    );
    tokio::time::resume();
}

/// A deferred Offer whose admission is refused by the held hard gate on the next dial still
/// lets that dial collect the record, costs exactly one punch copy and no spray, sends
/// nothing more while it waits (no re-arm), and a later dial repeats nothing.
#[tokio::test]
async fn a_refused_admission_of_the_deferred_offer_still_dials_the_record_without_a_repeat() {
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("loopback bind");
    let address = silent.local_addr().expect("local address");
    let events = RoleEventLog::new();
    let mut dialer = dialer(&events, Link::Answering).await;
    let _world = hard_world(&dialer).await;
    let (release, lookup) = gated();
    dialer.pending_resolve = Some(lookup);
    tokio::time::pause();
    let begin = Instant::now();
    // An attempt of 800 ms: the punch answers at once and the Probe defers for time.
    assert!(
        dialer
            .dial(begin + Duration::from_millis(800))
            .await
            .is_err()
    );
    let resumed = Instant::now();
    timeout(Duration::from_secs(1), dialer.ready())
        .await
        .expect("the deferral wakes the owner");
    assert_eq!(resumed.elapsed(), Duration::ZERO);
    // The gate is held only after the deferral: the next admission cannot start a trial.
    let held = dialer
        .resources
        .offer_right(peer_bytes())
        .expect("the gate was free");
    // The record is out before the next dial, so the refusal cannot hide it.
    assert!(release.send(Ok(vec![address])).is_ok());
    let again = Instant::now();
    assert!(dialer.dial(again + BUDGET).await.is_err());
    let candidate = first_trace(&events, "candidate").expect("the record was still dialed");
    assert!(
        candidate.at >= again,
        "the record was dialed by the refused dial"
    );
    assert!(dialer.pending_resolve.is_none(), "the record is collected");
    // Only the initial punch so far, and no spray at all.
    let settled = outgoing(&mut dialer, begin);
    assert_eq!(settled.len(), 1, "only the initial punch, none repeated");
    assert_eq!(
        sprays(&mut dialer, begin),
        0,
        "the refused round sprayed nothing"
    );
    // The refusal must drop the deferred epoch: nothing is sent while the dialer waits,
    // and the deferral neither sprays on a later dial nor expedites it any more.
    timeout(Duration::from_secs(1), dialer.ready())
        .await
        .expect_err("the dropped deferral no longer wakes the owner");
    assert_eq!(
        outgoing(&mut dialer, begin).len(),
        settled.len(),
        "the refusal sent nothing more before the later dial"
    );
    assert!(dialer.dial(Instant::now() + BUDGET).await.is_err());
    let sent = outgoing(&mut dialer, begin);
    assert_eq!(
        sent.len(),
        2,
        "the next ordinary dial punched once more, and only that"
    );
    assert_eq!(sprays(&mut dialer, begin), 0, "the epoch was not repeated");
    drop(held);
    tokio::time::resume();
}

/// A live dialer whose trial bounds are the real lane's, with the book already holding the
/// pair (cooldown, retry, or an occupied slot), does not expedite its short Probe: the
/// bounds refuse the Offer anyway, so nothing is deferred, nothing wakes the owner, and no
/// spray goes out.
#[tokio::test]
async fn a_blocked_lane_book_does_not_expedite_the_short_probe() {
    for blocker in ["cooldown", "retry", "slot"] {
        let events = RoleEventLog::new();
        let mut dialer = dialer(&events, Link::Answering).await;
        let _world = hard_world(&dialer).await;
        let book = TrialBook::default();
        let now = Instant::now();
        let members = Allowlist::new(&[peer_key()]).expect("the allowlist builds");
        let offers = LaneOffers::new(
            book.clone(),
            members,
            AdmissionGate::new(),
            LaneTrials::new(),
        );
        let ground = Real {
            nodes: crate::network::signaling::spray::remember_nodes(&[]),
            resources: dialer.resources.clone(),
            sink: None,
        };
        dialer.spray = Some(SprayDial::for_lane(ground, offers));
        assert!(
            dialer
                .spray
                .as_ref()
                .expect("the lane dial")
                .admits(peer_bytes()),
            "the lane serves the dialer's peer"
        );
        let held: Option<crate::startup::role::server_close::Offer> = match blocker {
            // The pair has had its trial: no Offer goes out for MIN_INTERVAL.
            "cooldown" => {
                drop(
                    book.offer(peer_bytes(), now)
                        .expect("the pair was free")
                        .answered()
                        .expect("the trial took the slot"),
                );
                None
            }
            // Nobody answered the last Offer: the next waits the retry gap.
            "retry" => {
                book.offer(peer_bytes(), now)
                    .expect("the pair was free")
                    .unanswered();
                None
            }
            // An Offer is outstanding: the one slot is taken, held until the checks ran.
            _ => Some(book.offer(peer_bytes(), now).expect("the pair was free")),
        };
        assert!(
            !dialer
                .spray
                .as_ref()
                .expect("the lane dial")
                .admits(peer_bytes()),
            "the book blocks the pair"
        );
        let (release, lookup) = gated();
        dialer.pending_resolve = Some(lookup);
        tokio::time::pause();
        let begin = Instant::now();
        // The punch answers at once and the Probe is short: nothing may defer.
        assert!(
            dialer
                .dial(begin + Duration::from_millis(800))
                .await
                .is_err()
        );
        timeout(Duration::from_secs(1), dialer.ready())
            .await
            .expect_err("the blocked bounds do not expedite the dialer");
        assert_eq!(
            sprays(&mut dialer, begin),
            0,
            "no spray under the blocked book"
        );
        assert!(dialer.pending_resolve.is_some(), "the record is kept");
        tokio::time::resume();
        drop(held);
        drop(release);
    }
}
