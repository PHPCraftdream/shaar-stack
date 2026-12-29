// The first open of a lane that is built while its record lookup still runs (PDN-3): the
// standby is dialed beside native, and native keeps its priority. The case is the lookup: it
// hands the lane the record when it chooses. Included into a module of
// `attached_role_cases.rs`, so no inner doc comment is allowed here.

use crate::network::{
    DialSlot, NativeDial, NetworkError, OuterAnswer, ProbeHandle, Session, SignaledEndpoint,
};
use crate::path::{Dialer, Mode, NativeObservation, PathKind, PolicyConfig, StandbyOwner};
use crate::startup::facade::OpenedStream;
use crate::startup::role::dialers::{
    LaneAddresses, LaneDial, MissingYggDialer, NativeDialer, NativePort,
};

use super::lane_cases::stopped;

use super::standby_cases::{
    LIMIT, Standing, closed, key_of, seed, standing, transit_closed, until,
};
use super::*;

/// The keys, the two Servers and A's lane to B, which knows no address yet.
async fn looking_lane(
    tags: (u8, u8),
    transit_tag: u8,
) -> (
    Standing,
    Standing,
    AttachedClient,
    LaneAddresses,
    YggTransport,
) {
    let (key_a, key_b) = (key_of(tags.0), key_of(tags.1));
    let (transit, port) = transit_listener(seed(transit_tag)).await;
    let of_a = Allowlist::new(&[key_b]).expect("A's allowlist builds");
    let of_b = Allowlist::new(&[key_a]).expect("B's allowlist builds");
    let a = standing(tags.0, port, of_a).await;
    let b = standing(tags.1, port, of_b).await;
    let stack_a = a.role.attached_stack().expect("A's attach stack");
    // The Yggdrasil route is up before the first dial: a standby dial that fails while it
    // settles is made again only after a pause.
    let reached = stack_a
        .resources
        .ygg_bridge_probe_for_tests(*key_b.as_bytes(), WAIT);
    timeout(WAIT, reached)
        .await
        .expect("the probe ends in time")
        .expect("B answers over Yggdrasil");
    let record = LaneAddresses::looking();
    let lane = AttachedClient::start(stack_a, key_a, key_b, record.clone());
    let lane = timeout(WAIT, lane)
        .await
        .expect("the attached role starts within the budget")
        .expect("the attached role starts");
    (a, b, lane, record, transit)
}

/// The path of an open, and its exact exchange.
async fn exchanged_over(opened: OpenedStream, own: PeerKey) -> StreamPath {
    let path = opened.path();
    let mut stream = opened.into_stream();
    let io = async {
        stream.write_all(b"first").await.expect("request write");
        stream.shutdown().await.expect("request finish");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.expect("reply read");
        reply
    };
    let reply = timeout(WAIT, io).await.expect("the exchange finishes");
    assert_eq!(
        reply,
        format!("{own}|first").into_bytes(),
        "an exact payload"
    );
    path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_arrives_after_the_first_attempt_still_gives_the_native_path() {
    let (mut a, mut b, mut to_b, record, transit) = looking_lane((41, 43), 42).await;
    let key_a = key_of(41);
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let case = async {
            let path = {
                let mut open = std::pin::pin!(to_b.open());
                // The first attempt holds a slot beside the standby's, then lets it go.
                let first_ended = async {
                    until("native and standby dial", || {
                        a.slots.available_permits() == LIMIT - 2
                    })
                    .await;
                    until("the first attempt ends", || {
                        a.slots.available_permits() == LIMIT - 1
                    })
                    .await;
                };
                tokio::select! {
                    _ = &mut open => panic!("the open waits for the native path"),
                    () = first_ended => {}
                }
                record.found(vec![b.gate.address]);
                let opened = timeout(OPEN_BOUND, open)
                    .await
                    .expect("the open answers within the bound")
                    .expect("the lane reaches B");
                exchanged_over(opened, key_a).await
            };
            assert_eq!(path, StreamPath::Native, "the direct path has priority");
            stopped(&mut to_b).await;
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_standby_leaves_the_last_slot_to_the_native_path() {
    let (mut a, mut b, mut to_b, record, transit) = looking_lane((45, 47), 46).await;
    let key_a = key_of(45);
    let taken: Vec<_> = (1..LIMIT)
        .map(|_| a.slots.try_admit().expect("a free slot"))
        .collect();
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let case = async {
            let path = {
                let mut open = std::pin::pin!(to_b.open());
                let last_taken = until("the last slot is taken", || {
                    a.slots.available_permits() == 0
                });
                tokio::select! {
                    _ = &mut open => panic!("the open waits for the native path"),
                    () = last_taken => {}
                }
                record.found(vec![b.gate.address]);
                let opened = timeout(OPEN_BOUND, open)
                    .await
                    .expect("the open answers within the bound")
                    .expect("the lane reaches B");
                exchanged_over(opened, key_a).await
            };
            assert_eq!(path, StreamPath::Native, "native had the slot");
            stopped(&mut to_b).await;
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    drop(taken);
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}

/// Turns red if a record that arrives after an attempt without it waits for the next
/// scheduled attempt: that one is an hour away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_arrives_between_attempts_is_dialed_at_once() {
    const HOUR: u64 = 3_600_000;
    let (key_a, key_b) = (key_of(49), key_of(51));
    let (transit, port) = transit_listener(seed(50)).await;
    let of_a = Allowlist::new(&[key_b]).expect("A's allowlist builds");
    let of_b = Allowlist::new(&[key_a]).expect("B's allowlist builds");
    let mut a = standing(49, port, of_a).await;
    let mut b = standing(51, port, of_b).await;
    let stack_a = a.role.attached_stack().expect("A's attach stack");
    let record = LaneAddresses::looking();
    let lane = LaneDial {
        addresses: record.clone(),
        refusals: tokio::sync::watch::channel(None).0,
        denied: false,
        informed: false,
    };
    let native = NativeDialer::attached(
        stack_a.dial.clone(),
        key_b.to_iroh(),
        stack_a.resources.clone(),
        lane,
        None,
    );
    let hourly = PolicyConfig {
        backoff_base: HOUR,
        backoff_cap: HOUR,
        ..PolicyConfig::default()
    };
    let mut owner = StandbyOwner::new(native, MissingYggDialer, Mode::Signal, hourly)
        .expect("a valid path policy");
    let (failed, mut ended) = tokio::sync::mpsc::unbounded_channel();
    owner.set_observer(move |seen| {
        if matches!(seen, NativeObservation::AttemptFailed { .. }) {
            let _ = failed.send(());
        }
    });
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let case = async {
            {
                let mut follow = std::pin::pin!(owner.follow_observing_route(|_| {}));
                tokio::select! {
                    _ = &mut follow => panic!("there is no record yet"),
                    _ = ended.recv() => {}
                }
                record.found(vec![b.gate.address]);
                let path = timeout(WAIT, follow)
                    .await
                    .expect("the record is dialed at once")
                    .expect("the lane reaches B");
                assert_eq!(path, PathKind::Native);
            }
            owner.close().await.expect("the owner closes");
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    drop((owner, stack_a));
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}

/// The real socket of a Server whose peer seems to be at a public address.
#[derive(Clone)]
struct Asking {
    dial: NativeDial,
    asked: Arc<AtomicUsize>,
    seen: std::net::SocketAddr,
}

impl NativePort for Asking {
    type Slot = DialSlot;

    fn reserve(&self) -> Result<DialSlot, NetworkError> {
        self.dial.reserve()
    }

    async fn dial_native(
        &self,
        slot: &DialSlot,
        peer: iroh_base::PublicKey,
        address: std::net::SocketAddr,
    ) -> Result<Session, NetworkError> {
        self.dial.dial_native(slot, peer, address).await
    }

    fn probes(&self) -> ProbeHandle {
        NativePort::probes(&self.dial)
    }

    fn bound(&self) -> std::net::SocketAddr {
        NativePort::bound(&self.dial)
    }

    fn carrier(&self) -> Option<&Arc<SignaledEndpoint>> {
        None
    }

    fn ask_outer(&self, link: &Session) -> Option<OuterAnswer> {
        assert!(
            self.dial.ask_outer(link).is_none(),
            "a peer at a local address is not asked"
        );
        self.asked.fetch_add(1, Ordering::SeqCst);
        let seen = self.seen;
        Some(Box::pin(async move { Ok(seen) }))
    }
}

/// A new link starts the question. The dialer of a rebuilt lane offers it again with its own new
/// link, and the schedule, which is not the dialer's, refuses it inside the minute.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_link_asks_for_the_outer_address_and_a_rebuilt_lane_does_not_ask_again() {
    let (key_a, key_b) = (key_of(61), key_of(63));
    let (transit, port) = transit_listener(seed(62)).await;
    let of_a = Allowlist::new(&[key_b]).expect("A's allowlist builds");
    let of_b = Allowlist::new(&[key_a]).expect("B's allowlist builds");
    let mut a = standing(61, port, of_a).await;
    let mut b = standing(63, port, of_b).await;
    let stack = a.role.attached_stack().expect("A's attach stack");
    let outer = stack.resources.outer_address().expect("A is live");
    let asked = Arc::new(AtomicUsize::new(0));
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let case = async {
            let first = std::net::SocketAddr::from(([8, 9, 10, 11], 4000));
            for (links, port) in [(1, 4000), (2, 4001)] {
                let seen = std::net::SocketAddr::new(first.ip(), port);
                let lane = LaneDial {
                    addresses: vec![b.gate.address].into(),
                    refusals: tokio::sync::watch::channel(None).0,
                    denied: false,
                    informed: false,
                };
                let asking = Asking {
                    dial: stack.dial.clone(),
                    asked: Arc::clone(&asked),
                    seen,
                };
                let resources = stack.resources.clone();
                let mut dialer =
                    NativeDialer::attached(asking, key_b.to_iroh(), resources, lane, None);
                let deadline = tokio::time::Instant::now() + OPEN_BOUND;
                let link = dialer.dial(deadline).await.expect("A reaches B");
                assert_eq!(
                    asked.load(Ordering::SeqCst),
                    links,
                    "each new link offers it"
                );
                until("the first answer is kept", || outer.seen() == Some(first)).await;
                assert!(outer.ask(key_b).is_none(), "the pause outlives the dialer");
                drop(link);
                dialer.close().await.expect("the dialer closes");
            }
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    drop(stack);
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}
