//! A denial in each phase of the native dial is kept and ends the attempts; another failure
//! in the same phase does not. Every case waits for an answer, never for time.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::identity::{Identity, PeerKey};
use crate::network::signaling::punch::{Kind, PunchLink, PunchMessage, SendError, encode};
use crate::network::{NetworkError, ProbeHandle};
use crate::path::{Mode, PathKind, PolicyConfig, StandbyError, StandbyOwner};

const BOUND: Duration = Duration::from_secs(30);
const CLIENT: u8 = 0xD8;
const SERVER: u8 = 0xD9;

fn identity(seed: u8) -> Identity {
    Identity::from_seed([seed; 32])
}

fn key(seed: u8) -> PublicKey {
    identity(seed).transport_key().public()
}

fn candidate() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9))
}

/// A public address that never answers.
const SILENT: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7)),
    40_000,
);

/// A socket whose every connect fails with one scripted error.
#[derive(Clone)]
struct Failing {
    error: NetworkError,
    connects: Arc<AtomicUsize>,
    dialed: Arc<std::sync::Mutex<Vec<SocketAddr>>>,
}

impl Failing {
    fn new(error: NetworkError) -> Self {
        Self {
            error,
            connects: Arc::default(),
            dialed: Arc::default(),
        }
    }
}

impl NativePort for Failing {
    type Slot = ();

    fn reserve(&self) -> Result<(), NetworkError> {
        Ok(())
    }

    async fn dial_native(
        &self,
        _: &(),
        _: PublicKey,
        address: SocketAddr,
    ) -> Result<Session, NetworkError> {
        self.connects.fetch_add(1, Ordering::SeqCst);
        self.dialed.lock().unwrap().push(address);
        if address == SILENT {
            return std::future::pending().await;
        }
        Err(self.error)
    }

    fn probes(&self) -> ProbeHandle {
        unreachable!("a loopback candidate is dialed without a probe")
    }

    fn bound(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 1))
    }

    fn carrier(&self) -> Option<&Arc<SignaledEndpoint>> {
        None
    }
}

#[tokio::test]
async fn failed_hint_retries_after_empty_records_then_new_record_reopens_only_it() {
    use crate::native_discovery::runtime::owner::ResolvedAddresses;
    use crate::startup::resources::{HeldLookup, SharedResources};

    let port = Failing::new(NetworkError::Closed);
    let hint = candidate();
    let mut dialer = NativeDialer::over(
        port.clone(),
        key(SERVER),
        SharedResources::detached_for_tests(),
        tokio::sync::watch::channel(None).0,
        None,
        None,
    );
    dialer.hints = vec![hint];
    dialer.candidates = vec![hint];

    let attempts = 12;
    for attempt in 0..attempts {
        if attempt > 0 {
            dialer.pending_resolve = Some(HeldLookup::spawn(
                async { Ok(ResolvedAddresses::for_tests(Vec::new())) },
                |_| ("empty".to_owned(), 0),
            ));
        }
        assert!(Box::pin(dialer.dial(Instant::now() + BOUND)).await.is_err());
        assert_eq!(port.connects.load(Ordering::SeqCst), attempt + 1);
        assert_eq!(dialer.failed, vec![hint]);
        assert!(dialer.candidates.is_empty());
        if attempt > 0 {
            assert!(dialer.pending_resolve.is_none());
        }
    }

    let record = port.bound();
    dialer.pending_resolve = Some(HeldLookup::spawn(
        async move { Ok(ResolvedAddresses::for_tests_with_sequence(vec![record], 1)) },
        |_| ("record".to_owned(), 1),
    ));
    let before = port.connects.load(Ordering::SeqCst);
    assert_eq!(*port.dialed.lock().unwrap(), vec![hint; attempts]);
    assert!(Box::pin(dialer.dial(Instant::now() + BOUND)).await.is_err());
    assert_eq!(port.connects.load(Ordering::SeqCst), before + 1);
    assert_eq!(
        port.dialed.lock().unwrap().last(),
        Some(&record),
        "not the hint"
    );
    assert_eq!(dialer.failed, vec![record]);
    assert!(dialer.pending_resolve.is_none());

    let lane = LaneDial {
        addresses: LaneAddresses::from(Vec::new()),
        refusals: tokio::sync::watch::channel(None).0,
        denied: false,
        informed: true,
    };
    let mut attached = NativeDialer::attached(
        port.clone(),
        key(SERVER),
        SharedResources::detached_for_tests(),
        lane,
        None,
    );
    assert!(
        Box::pin(attached.dial(Instant::now() + BOUND))
            .await
            .is_err()
    );
    assert_eq!(port.connects.load(Ordering::SeqCst), before + 1);
}

/// A configured address that never answers comes back in every attempt, and each time it is cut
/// for the punch: a cut that is spent once would leave the later punches without time.
#[tokio::test(start_paused = true)]
async fn a_silent_configured_address_leaves_the_punch_its_time_in_every_attempt() {
    let port = Failing::new(NetworkError::Closed);
    let resources = SharedResources::detached_for_tests();
    let note = tokio::sync::watch::channel(None).0;
    let mut dialer = NativeDialer::over(port.clone(), key(SERVER), resources, note, None, None);
    dialer.hints = vec![SILENT];
    for attempt in 1..=3 {
        let deadline = Instant::now() + Duration::from_secs(3);
        let phase = dialer.direct_phase(&(), deadline, true, true, None).await;
        assert!(matches!(phase, Ok(None)), "nobody answers");
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            left >= Duration::from_secs(1),
            "attempt {attempt}: {left:?}"
        );
        assert_eq!(port.connects.load(Ordering::SeqCst), attempt);
        assert!(dialer.candidates.is_empty() && dialer.failed.is_empty());
    }
}

#[tokio::test]
async fn a_denied_candidate_ends_the_attempts_and_a_closed_one_does_not() {
    for (error, denied) in [
        (NetworkError::AccessDenied, true),
        (NetworkError::Closed, false),
    ] {
        let port = Failing::new(error);
        let lane = LaneDial {
            addresses: vec![candidate()].into(),
            refusals: tokio::sync::watch::channel(None).0,
            denied: false,
            informed: false,
        };
        let mut dialer = NativeDialer::attached(
            port.clone(),
            key(SERVER),
            SharedResources::detached_for_tests(),
            lane,
            None,
        );
        // A failed set from an earlier record, pinned by its sequence: the lane's listing
        // clears both, so the record of this attempt is judged afresh.
        dialer.failed = vec![candidate()];
        dialer.failed_sequence = Some(3);
        dialer
            .resolve_candidates(Instant::now() + BOUND)
            .await
            .expect("the lane lists its candidates");
        assert!(dialer.failed.is_empty());
        assert_eq!(dialer.failed_sequence, None);
        for _ in 0..2 {
            assert!(dialer.dial(Instant::now() + BOUND).await.is_err());
        }
        assert_eq!(dialer.denied(), denied, "{error:?}");
        let connects = if denied { 1 } else { 2 };
        assert_eq!(port.connects.load(Ordering::SeqCst), connects, "{error:?}");
    }
}

/// A punch link whose peer answers the Offer with one candidate.
struct Answering(Option<Vec<u8>>);

impl PunchLink for Answering {
    async fn send(&self, _: &PunchMessage, _: Duration) -> Result<(), SendError> {
        Ok(())
    }

    async fn send_raw(&self, _: &[u8], _: Duration) -> Result<(), SendError> {
        Ok(())
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        match self.0.take() {
            Some(answer) => Some(answer),
            None => std::future::pending().await,
        }
    }
}

#[tokio::test]
async fn a_denied_punched_dial_is_noted_and_a_closed_one_is_not() {
    for (error, denied) in [
        (NetworkError::AccessDenied, true),
        (NetworkError::Closed, false),
    ] {
        let answer = encode(&PunchMessage {
            kind: Kind::Answer,
            epoch: 1,
            candidates: vec![candidate()],
        });
        let mut link = Answering(Some(answer.expect("the answer encodes")));
        let port = Failing::new(error);
        let denial = Denial::default();
        let resources = SharedResources::detached_for_tests();
        let (session, _) = punch_round(
            &mut link,
            port.clone(),
            (),
            key(SERVER),
            (1, punch::ScanEpoch::new()),
            &resources,
            Instant::now() + BOUND,
            None,
            &denial,
            false,
        )
        .await;
        assert!(session.is_none());
        assert_eq!(port.connects.load(Ordering::SeqCst), 1, "{error:?}");
        assert_eq!(denial.is_set(), denied, "{error:?}");
    }
}

#[tokio::test]
async fn a_denied_negotiation_is_noted_and_a_late_one_is_not() {
    for (error, denied) in [
        (NetworkError::AccessDenied, true),
        (NetworkError::Deadline, false),
    ] {
        let denial = Denial::default();
        let dial = std::future::ready(Err(error));
        let outcome = negotiated(dial, Instant::now() + BOUND, &denial).await;
        assert!(outcome.is_err());
        assert_eq!(denial.is_set(), denied, "{error:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_that_the_peer_denies_stops_the_dialer_and_a_refused_one_does_not() {
    for denied in [true, false] {
        let mut server = SignaledEndpoint::bind(
            &identity(SERVER),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            &[key(CLIENT)],
            crate::network::Limits::default(),
        )
        .await
        .expect("the server endpoint binds");
        let endpoint = SignaledEndpoint::bind(
            &identity(CLIENT),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            &[],
            crate::network::Limits::default(),
        )
        .await
        .expect("the client endpoint binds");
        let mut dialer = NativeDialer::new(
            Arc::new(endpoint),
            key(SERVER),
            SharedResources::detached_for_tests(),
            vec![server.local_addr()],
            None,
            tokio::sync::watch::channel(None).0,
            None,
            crate::network::signaling::spray::remember_nodes(&[]),
            None,
        );
        let (dialed, accepted) = tokio::join!(dialer.dial(Instant::now() + BOUND), server.accept());
        let session = dialed.expect("the dial connects");
        let accepted = accepted.expect("the server accepts");
        assert_eq!(accepted.peer_id(), PeerKey::from_iroh(key(CLIENT)));
        if denied {
            accepted.deny();
        } else {
            accepted.refuse();
        }
        session.closed().await;
        dialer.lost(&session).await;
        assert_eq!(dialer.denied(), denied);
    }
}

/// One side of an owner: it fails, is denied, or connects.
struct Side {
    answer: Result<(), NetworkError>,
    denial: Denial,
    dials: Arc<AtomicUsize>,
    /// Loses the link that it holds.
    lose: Arc<tokio::sync::Notify>,
}

impl Side {
    fn new(answer: Result<(), NetworkError>) -> Self {
        Self {
            answer,
            denial: Denial::default(),
            dials: Arc::default(),
            lose: Arc::default(),
        }
    }
}

impl Dialer for Side {
    type Link = ();

    async fn dial(&mut self, _: Instant) -> Result<(), DialError> {
        if self.denial.is_set() {
            return Err(DialError);
        }
        self.dials.fetch_add(1, Ordering::SeqCst);
        self.answer.map_err(|error| {
            self.denial.note(error);
            DialError
        })
    }

    fn denied(&self) -> bool {
        self.denial.is_set()
    }

    async fn lost(&mut self, _: &()) {
        self.lose.notified().await;
    }

    async fn close(&mut self) -> Result<(), DialError> {
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn an_owner_dials_no_fallback_after_a_denial_and_does_after_a_failure() {
    for (error, denied) in [
        (NetworkError::AccessDenied, true),
        (NetworkError::Closed, false),
    ] {
        let fallback = Side::new(Ok(()));
        let dials = Arc::clone(&fallback.dials);
        let mut owner = StandbyOwner::new(
            Side::new(Err(error)),
            fallback,
            Mode::Standby,
            PolicyConfig::default(),
        )
        .expect("the default path policy is valid")
        .on_demand();
        let expected = if denied {
            Err(StandbyError::Denied)
        } else {
            Ok(PathKind::Yggdrasil)
        };
        assert_eq!(owner.follow().await, expected, "{error:?}");
        assert_eq!(dials.load(Ordering::SeqCst), usize::from(!denied));
    }
}

#[tokio::test(start_paused = true)]
async fn a_denial_of_the_fallback_ends_the_owner() {
    let mut owner = StandbyOwner::new(
        Side::new(Err(NetworkError::Closed)),
        Side::new(Err(NetworkError::AccessDenied)),
        Mode::Standby,
        PolicyConfig::default(),
    )
    .expect("the default path policy is valid");
    assert_eq!(owner.follow().await, Err(StandbyError::Denied));
}

#[tokio::test(start_paused = true)]
async fn a_held_link_outlives_a_denial_of_the_other_side() {
    let native = Side::new(Ok(()));
    let fallback = Side::new(Err(NetworkError::AccessDenied));
    let (lose, dials) = (Arc::clone(&native.lose), Arc::clone(&fallback.dials));
    let mut owner = StandbyOwner::new(native, fallback, Mode::Standby, PolicyConfig::default())
        .expect("the default path policy is valid");
    assert_eq!(owner.follow().await, Ok(PathKind::Native));
    // The clock is paused: it moves only once the owner has nothing left to do.
    assert!(tokio::time::timeout(BOUND, owner.follow()).await.is_err());
    assert_eq!(
        dials.load(Ordering::SeqCst),
        1,
        "a denied dialer is not asked again"
    );
    assert!(owner.route().is_some());
    lose.notify_one();
    assert_eq!(owner.follow().await, Err(StandbyError::Denied));
}
