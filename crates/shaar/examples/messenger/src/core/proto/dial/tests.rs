//! The walk over a contact's keys against a scripted dialer that records every call.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use shaar::identity::Identity;
use shaar::network::{ForwardError, NetworkError};
use shaar::startup::facade::PeerError;
use shaar::{PeerKey, SdkError};
use tokio::sync::oneshot;

use super::{
    Connected, Dialer, FailedDial, Halt, RETRY_FIRST, RETRY_MAX, WALK_BOUND, WalkError,
    connect_contact, retry_delay, walk,
};

type Failure = fn() -> SdkError;
type Signal = Mutex<Option<oneshot::Sender<()>>>;

/// Errors after which the walk goes on to the next key.
const CURABLE: [Failure; 9] = [
    || SdkError::Peer(PeerError::NotFound),
    || SdkError::Peer(PeerError::LookupFailed),
    || SdkError::Peer(PeerError::PeerDown),
    || SdkError::Network(NetworkError::AccessDenied),
    || SdkError::Network(NetworkError::PeerMismatch),
    || SdkError::Forward(ForwardError::AccessDenied),
    || SdkError::Forward(ForwardError::PathUnavailable),
    || SdkError::Forward(ForwardError::Deadline),
    || SdkError::Forward(ForwardError::PeerClosed),
];

/// Errors that halt the walk at any key: the named ones and a sample of the unlisted.
const HALTING: [Failure; 10] = [
    || SdkError::Forward(ForwardError::LimitReached),
    || SdkError::Forward(ForwardError::Capacity),
    || SdkError::Closed,
    || SdkError::Peer(PeerError::LimitReached { limit: 16 }),
    || SdkError::Peer(PeerError::NotComposed),
    || SdkError::Forward(ForwardError::Protocol),
    || SdkError::Forward(ForwardError::TaskFailure),
    || SdkError::Network(NetworkError::Deadline),
    || SdkError::Network(NetworkError::Capacity),
    || SdkError::RolePanicked,
];

fn key(tag: u8) -> PeerKey {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"dIal");
    PeerKey::of(&Identity::from_seed(seed))
}

fn keys(tags: &[u8]) -> Vec<PeerKey> {
    tags.iter().map(|tag| key(*tag)).collect()
}

fn failed_keys(failed: &[FailedDial]) -> Vec<PeerKey> {
    failed.iter().map(|dial| dial.key).collect()
}

#[derive(Clone, Copy)]
enum Reply {
    Answer,
    Fail(Failure),
    /// Never answers.
    Hang,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Call {
    Open(PeerKey),
    /// A hanging open was dropped.
    Dropped(PeerKey),
    Release(PeerKey),
}

#[derive(Default)]
struct Fake {
    replies: HashMap<PeerKey, Reply>,
    broken_release: Option<(PeerKey, Failure)>,
    /// Sent when a hanging open starts.
    on_hang: Signal,
    /// Sent when the first release starts.
    on_release: Signal,
    calls: Mutex<Vec<Call>>,
}

impl Fake {
    fn new(replies: &[(u8, Reply)]) -> Self {
        Self {
            replies: replies
                .iter()
                .map(|(tag, reply)| (key(*tag), *reply))
                .collect(),
            ..Self::default()
        }
    }

    fn record(&self, call: Call) {
        self.calls.lock().unwrap().push(call);
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

fn fire(signal: &Signal) {
    if let Some(sender) = signal.lock().unwrap().take() {
        let _ = sender.send(());
    }
}

struct Abandoned<'a>(&'a Fake, PeerKey);

impl Drop for Abandoned<'_> {
    fn drop(&mut self) {
        self.0.record(Call::Dropped(self.1));
    }
}

impl Dialer for Fake {
    type Stream = PeerKey;

    async fn open(&self, key: PeerKey) -> Result<PeerKey, SdkError> {
        self.record(Call::Open(key));
        match self.replies[&key] {
            Reply::Answer => Ok(key),
            Reply::Fail(error) => Err(error()),
            Reply::Hang => {
                let _abandoned = Abandoned(self, key);
                fire(&self.on_hang);
                std::future::pending().await
            }
        }
    }

    async fn release(&self, key: PeerKey) -> Result<(), SdkError> {
        self.record(Call::Release(key));
        fire(&self.on_release);
        match self.broken_release {
            Some((broken, error)) if broken == key => Err(error()),
            _ => Ok(()),
        }
    }
}

/// A walk that nobody stops.
async fn run(fake: &Fake, tags: &[u8]) -> Result<Connected<PeerKey>, WalkError> {
    let (_keep, stop) = oneshot::channel();
    connect_contact(fake, &keys(tags), stop).await
}

#[tokio::test]
async fn the_first_success_ends_the_walk_after_the_failed_key_is_released() {
    let fake = Fake::new(&[
        (1, Reply::Fail(CURABLE[0])),
        (2, Reply::Answer),
        (3, Reply::Answer),
    ]);
    let connected = run(&fake, &[1, 2, 3])
        .await
        .expect("the second key answers");
    assert_eq!(connected.key, key(2));
    assert_eq!(connected.stream, key(2));
    assert_eq!(failed_keys(&connected.failed), keys(&[1]));
    assert_eq!(
        fake.calls(),
        [
            Call::Open(key(1)),
            Call::Release(key(1)),
            Call::Open(key(2)),
        ]
    );
}

#[tokio::test]
async fn every_curable_error_releases_its_key_and_all_failures_return_in_order() {
    let tags: Vec<u8> = (1..=9).collect();
    let replies: Vec<(u8, Reply)> = tags.iter().copied().zip(CURABLE.map(Reply::Fail)).collect();
    let fake = Fake::new(&replies);
    let Err(WalkError::AllFailed(failed)) = run(&fake, &tags).await else {
        panic!("every key fails");
    };
    assert_eq!(failed_keys(&failed), keys(&tags));
    for (dial, error) in failed.iter().zip(CURABLE) {
        assert_eq!(dial.error.to_string(), error().to_string());
    }
    let expected: Vec<Call> = keys(&tags)
        .into_iter()
        .flat_map(|key| [Call::Open(key), Call::Release(key)])
        .collect();
    assert_eq!(fake.calls(), expected);
}

#[tokio::test]
async fn each_halting_error_ends_the_walk_with_no_further_call() {
    for halting in HALTING {
        let fake = Fake::new(&[
            (1, Reply::Fail(CURABLE[0])),
            (2, Reply::Fail(halting)),
            (3, Reply::Answer),
        ]);
        let Err(WalkError::Halted {
            at,
            cause: Halt::Error(cause),
            failed,
        }) = run(&fake, &[1, 2, 3]).await
        else {
            panic!("{} must halt the walk", halting());
        };
        assert_eq!(at, key(2));
        assert_eq!(cause.to_string(), halting().to_string());
        assert_eq!(failed_keys(&failed), keys(&[1]));
        assert_eq!(
            fake.calls(),
            [
                Call::Open(key(1)),
                Call::Release(key(1)),
                Call::Open(key(2)),
            ]
        );
    }
}

#[tokio::test]
async fn a_stream_reset_halts_at_the_first_key_only() {
    let reset: Failure = || SdkError::Forward(ForwardError::StreamReset);
    let fake = Fake::new(&[(1, Reply::Fail(reset)), (2, Reply::Answer)]);
    let Err(WalkError::Halted { at, failed, .. }) = run(&fake, &[1, 2]).await else {
        panic!("a reset at the first key halts the walk");
    };
    assert_eq!(at, key(1));
    assert!(failed.is_empty());
    assert_eq!(fake.calls(), [Call::Open(key(1))]);

    let fake = Fake::new(&[
        (1, Reply::Fail(CURABLE[0])),
        (2, Reply::Fail(reset)),
        (3, Reply::Answer),
    ]);
    let connected = run(&fake, &[1, 2, 3])
        .await
        .expect("the third key does answer");
    assert_eq!(connected.key, key(3));
    assert_eq!(failed_keys(&connected.failed), keys(&[1, 2]));
    assert_eq!(
        fake.calls(),
        [
            Call::Open(key(1)),
            Call::Release(key(1)),
            Call::Open(key(2)),
            Call::Release(key(2)),
            Call::Open(key(3)),
        ]
    );

    let fake = Fake::new(&[(1, Reply::Fail(CURABLE[0])), (2, Reply::Fail(reset))]);
    let Err(WalkError::AllFailed(failed)) = run(&fake, &[1, 2]).await else {
        panic!("a reset at the last key ends the walk as any failure");
    };
    assert_eq!(failed_keys(&failed), keys(&[1, 2]));
}

#[tokio::test]
async fn a_failed_release_halts_the_walk() {
    let mut fake = Fake::new(&[(1, Reply::Fail(CURABLE[0])), (2, Reply::Answer)]);
    let panicked: Failure = || SdkError::Forward(ForwardError::TaskFailure);
    fake.broken_release = Some((key(1), panicked));
    let Err(WalkError::Halted {
        at,
        cause: Halt::Error(cause),
        failed,
    }) = run(&fake, &[1, 2]).await
    else {
        panic!("a release error halts the walk");
    };
    assert_eq!(at, key(1));
    assert_eq!(cause.to_string(), panicked().to_string());
    assert_eq!(failed_keys(&failed), keys(&[1]));
    assert_eq!(fake.calls(), [Call::Open(key(1)), Call::Release(key(1))]);
}

#[tokio::test]
async fn a_stop_drops_the_open_and_releases_the_key_in_flight() {
    let mut fake = Fake::new(&[
        (1, Reply::Fail(CURABLE[0])),
        (2, Reply::Hang),
        (3, Reply::Answer),
    ]);
    let (stop_sender, stop) = oneshot::channel();
    fake.on_hang = Mutex::new(Some(stop_sender));
    let outcome = connect_contact(&fake, &keys(&[1, 2, 3]), stop).await;
    let Err(error @ WalkError::Cancelled { .. }) = outcome else {
        panic!("the stop cancels the walk");
    };
    assert_eq!(error.to_string(), "the walk was cancelled");
    let WalkError::Cancelled { failed } = error else {
        unreachable!("matched above");
    };
    assert_eq!(failed_keys(&failed), keys(&[1]));
    assert_eq!(
        fake.calls(),
        [
            Call::Open(key(1)),
            Call::Release(key(1)),
            Call::Open(key(2)),
            Call::Dropped(key(2)),
            Call::Release(key(2)),
        ]
    );
}

#[tokio::test]
async fn a_stop_sent_or_dropped_before_the_walk_makes_no_call() {
    for send in [true, false] {
        let fake = Fake::new(&[(1, Reply::Answer)]);
        let (stop_sender, stop) = oneshot::channel();
        if send {
            stop_sender.send(()).unwrap();
        } else {
            drop(stop_sender);
        }
        let Err(WalkError::Cancelled { failed }) = connect_contact(&fake, &keys(&[1]), stop).await
        else {
            panic!("a stopped walk is cancelled");
        };
        assert!(failed.is_empty());
        assert!(fake.calls().is_empty());
    }
}

#[tokio::test]
async fn a_stop_during_a_release_opens_no_further_key() {
    let mut fake = Fake::new(&[(1, Reply::Fail(CURABLE[0])), (2, Reply::Answer)]);
    let (stop_sender, stop) = oneshot::channel();
    fake.on_release = Mutex::new(Some(stop_sender));
    let Err(WalkError::Cancelled { failed }) = connect_contact(&fake, &keys(&[1, 2]), stop).await
    else {
        panic!("the stop cancels the walk");
    };
    assert_eq!(failed_keys(&failed), keys(&[1]));
    assert_eq!(fake.calls(), [Call::Open(key(1)), Call::Release(key(1))]);
}

#[tokio::test]
async fn no_key_is_dialed_twice_and_an_empty_order_dials_nothing() {
    let fake = Fake::new(&[(1, Reply::Fail(CURABLE[0])), (2, Reply::Fail(CURABLE[1]))]);
    let Err(WalkError::AllFailed(failed)) = run(&fake, &[1, 2, 1, 2, 1]).await else {
        panic!("both keys fail");
    };
    assert_eq!(failed_keys(&failed), keys(&[1, 2]));
    assert_eq!(
        fake.calls(),
        [
            Call::Open(key(1)),
            Call::Release(key(1)),
            Call::Open(key(2)),
            Call::Release(key(2)),
        ]
    );
    let fake = Fake::new(&[]);
    let Err(WalkError::AllFailed(failed)) = run(&fake, &[]).await else {
        panic!("an empty order connects nothing");
    };
    assert!(failed.is_empty());
    assert!(fake.calls().is_empty());
}

// The expiry is a future here: the package's tokio has no paused test clock.
#[tokio::test]
async fn the_walk_bound_halts_at_the_key_in_flight_and_releases_it() {
    assert_eq!(WALK_BOUND, Duration::from_secs(120));
    let mut fake = Fake::new(&[
        (1, Reply::Fail(CURABLE[0])),
        (2, Reply::Hang),
        (3, Reply::Answer),
    ]);
    let (expire, expired) = oneshot::channel::<()>();
    fake.on_hang = Mutex::new(Some(expire));
    let (_keep, stop) = oneshot::channel();
    let expiry = async {
        let _ = expired.await;
    };
    let outcome = walk(&fake, &keys(&[1, 2, 3]), stop, expiry).await;
    let Err(WalkError::Halted {
        at,
        cause: Halt::Expired,
        failed,
    }) = outcome
    else {
        panic!("the bound halts the walk");
    };
    assert_eq!(at, key(2));
    assert_eq!(failed_keys(&failed), keys(&[1]));
    assert_eq!(
        fake.calls(),
        [
            Call::Open(key(1)),
            Call::Release(key(1)),
            Call::Open(key(2)),
            Call::Dropped(key(2)),
            Call::Release(key(2)),
        ]
    );
}

#[tokio::test]
async fn a_passed_bound_opens_nothing() {
    let fake = Fake::new(&[(1, Reply::Answer)]);
    let (_keep, stop) = oneshot::channel();
    let outcome = walk(&fake, &keys(&[1]), stop, std::future::ready(())).await;
    let Err(error) = outcome else {
        panic!("no key is opened after the bound");
    };
    assert_eq!(error.to_string(), "the walk bound passed");
    assert!(fake.calls().is_empty());
}

#[test]
fn the_retry_delay_doubles_from_thirty_seconds_to_ten_minutes() {
    assert_eq!(RETRY_FIRST, Duration::from_secs(30));
    assert_eq!(RETRY_MAX, Duration::from_secs(600));
    let table = [
        (0, 30),
        (1, 60),
        (2, 120),
        (3, 240),
        (4, 480),
        (5, 600),
        (6, 600),
        (31, 600),
        (32, 600),
        (u32::MAX, 600),
    ];
    for (retry, seconds) in table {
        assert_eq!(retry_delay(retry), Duration::from_secs(seconds));
    }
}
