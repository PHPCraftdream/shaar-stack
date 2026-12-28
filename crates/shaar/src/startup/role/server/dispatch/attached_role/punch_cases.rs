// Lanes punch over the desk (PDN-2): two composed Servers on ONE loopback transit, whose
// lanes are given only a silent direct candidate, so a session can only come from the punch.
// Included into a module of `attached_role_cases.rs`, so no inner doc comment is allowed here.

use iroh_base::PublicKey;
use shaar_ygg::DatagramError;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::network::signaling::punch::PunchChannel;
use crate::network::signaling::spray::Role;
use crate::network::{
    DialSlot, NativeDial, NetworkError, ProbeHandle, RotationOffer, RotationPhase, Session,
    SignaledEndpoint,
};
use crate::path::{Dialer, Mode, PolicyConfig, Route, StandbyOwner};
use crate::startup::facade::OpenedStream;
use crate::startup::resources::TrialWorld;
use crate::startup::role::dialers::{LaneDial, MissingYggDialer, NativeDialer, NativePort};
use crate::startup::role::server::dispatch::attached_role::AttachedRole;
use crate::startup::role::server_close::{DeskClaim, DeskHandle, set_punch_candidates_for_tests};

use super::lane_cases::{started, stopped};
use super::*;

/// One composed Server of a pair whose bridges meet on one transit.
struct Punching {
    role: ServerRole,
    config: ServerConfig,
    _bootstrap: std::net::UdpSocket,
}

async fn punching_server(
    tag: u8,
    transit_port: u16,
    allow: Allowlist,
    hits: &Arc<AtomicUsize>,
) -> Punching {
    let (bootstrap, bootstrap_address) = silent_udp_bootstrap();
    let config = role_config(
        reserved_udp_bind(),
        bootstrap_address,
        reserved_tcp_bind(),
        transit_port,
    );
    let mut role = ServerRole::new(
        config.clone(),
        &Identity::from_seed(attach_seed(tag)),
        allow,
        Limits::new(8).expect("fixture limits"),
        RoleOptions::default(),
    )
    .expect("the composed server role builds")
    .with_handler(replying_handler(Arc::clone(hits)));
    timeout(START_BUDGET, role.start())
        .await
        .expect("the composed server role starts within the budget")
        .expect("the composed server role goes live");
    let native = loopback_of(role.native_addr().expect("a native address"));
    // What its Answers carry: the fixture has no NAT whose mapping it could learn.
    set_punch_candidates_for_tests(native.port(), vec![native]);
    Punching {
        role,
        config,
        _bootstrap: bootstrap,
    }
}

async fn closed(mut server: Punching) {
    timeout(CLOSE_BUDGET, server.role.shutdown())
        .await
        .expect("the Server closes within the budget")
        .expect("the Server closes cleanly");
    assert_binds_released(&server.config);
}

async fn transit_closed(transit: YggTransport) {
    timeout(CLOSE_BUDGET, transit.close())
        .await
        .expect("the transit closes within the budget")
        .expect("the transit closes cleanly");
}

fn key_of(tag: u8) -> PeerKey {
    PeerKey::of(&Identity::from_seed(attach_seed(tag)))
}

/// A bound socket that answers nothing, and its address.
fn silent_candidate() -> (std::net::UdpSocket, SocketAddr) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("the silent candidate binds");
    let address = socket.local_addr().expect("the silent candidate address");
    (socket, address)
}

async fn opened(client: &AttachedClient) -> OpenedStream {
    timeout(OPEN_BOUND, client.open())
        .await
        .expect("the open answers within the bound")
        .expect("the lane punches to the destination")
}

async fn echoed(opened: OpenedStream, own: PeerKey) {
    assert_eq!(opened.path(), StreamPath::Native);
    exchanged(opened.into_stream(), own).await;
}

/// One request and its exact reply: the handler saw `own` and the payload.
async fn exchanged(mut stream: ServiceStream, own: PeerKey) {
    let io = async {
        stream
            .write_all(b"punched")
            .await
            .expect("the request write");
        stream.shutdown().await.expect("the request finish");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.expect("reply read");
        reply
    };
    let reply = timeout(WAIT, io).await.expect("the exchange finishes");
    assert_eq!(
        reply,
        format!("{own}|punched").into_bytes(),
        "an exact echo"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_lanes_that_allow_each_other_punch_at_once_and_echo_on_native() {
    let (key_a, key_b) = (key_of(0x91), key_of(0x93));
    let (transit, port) = transit_listener(attach_seed(0x92)).await;
    let (hits_a, hits_b) = (Arc::default(), Arc::default());
    let of_a = Allowlist::new(&[key_b]).expect("A's allowlist builds");
    let of_b = Allowlist::new(&[key_a]).expect("B's allowlist builds");
    let mut a = punching_server(0x91, port, of_a, &hits_a).await;
    let mut b = punching_server(0x93, port, of_b, &hits_b).await;
    let (_silent, silent_address) = silent_candidate();
    let stack_a = a.role.attached_stack().expect("A's attach stack");
    let stack_b = b.role.attached_stack().expect("B's attach stack");
    assert!(stack_a.desk.is_some(), "a relay-less Server lends its desk");
    let lane = LaneDial {
        addresses: Vec::new().into(),
        refusals: tokio::sync::watch::channel(None).0,
        denied: false,
        informed: false,
    };
    let dialer = NativeDialer::attached(
        stack_a.dial.clone(),
        key_b.to_iroh(),
        stack_a.resources.clone(),
        lane,
        None,
    );
    assert!(
        dialer.trial().is_none(),
        "a lane without a punch link runs no birthday trial"
    );
    drop(dialer);
    let mut to_b = started(stack_a, key_a, key_b, vec![silent_address]).await;
    let mut to_a = started(stack_b, key_b, key_a, vec![silent_address]).await;
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let case = async {
            // Both dial at the same moment; each uses its stream at once.
            let at_b = async { echoed(opened(&to_b).await, key_a).await };
            let at_a = async { echoed(opened(&to_a).await, key_b).await };
            tokio::join!(at_b, at_a);
            stopped(&mut to_b).await;
            stopped(&mut to_a).await;
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    assert_eq!(hits_a.load(Ordering::SeqCst), 1, "A served B once");
    assert_eq!(hits_b.load(Ordering::SeqCst), 1, "B served A once");
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lane_with_a_punch_link_has_a_trial_bound_by_its_server() {
    let (key_b, key_c) = (key_of(0xb3), key_of(0xb5));
    let (transit, port) = transit_listener(attach_seed(0xb2)).await;
    let table = Allowlist::new(&[key_b]).expect("A's allowlist builds");
    let mut a = punching_server(0xb1, port, table.clone(), &Arc::default()).await;
    let stack = a.role.attached_stack().expect("A's attach stack");
    let gate = a.role.admission.clone();
    let desk = stack.desk.clone().expect("A's desk");
    let (claim_b, claim_c) = (desk.claim(key_b), desk.claim(key_c));
    {
        let mut shutdown = std::pin::pin!(std::future::pending::<()>());
        let mut run = std::pin::pin!(a.role.run(&mut shutdown));
        let case = async {
            // The responders start, and arm the desk, at the first poll of `run`.
            tokio::task::yield_now().await;
            let dialer = |peer: PeerKey, claim: &DeskClaim| {
                NativeDialer::attached(
                    stack.dial.clone(),
                    peer.to_iroh(),
                    stack.resources.clone(),
                    public_lane(),
                    Some(claim.link()),
                )
            };
            let to_b = dialer(key_b, &claim_b);
            let trial = to_b.trial().expect("an armed desk gives a lane its trial");
            assert!(trial.admits(*key_b.as_bytes()));
            gate.close();
            assert!(!trial.admits(*key_b.as_bytes()), "paused");
            gate.open();
            assert!(trial.admits(*key_b.as_bytes()));
            table.remove(key_b, false).expect("removed");
            assert!(!trial.admits(*key_b.as_bytes()), "removed");
            let to_c = dialer(key_c, &claim_c);
            let trial = to_c.trial().expect("a trial");
            assert!(!trial.admits(*key_c.as_bytes()), "never listed");
        };
        driving(run.as_mut(), case).await;
    }
    drop((claim_b, claim_c, desk, stack));
    closed(a).await;
    transit_closed(transit).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lane_punches_to_a_key_its_server_does_not_admit_and_answers_it_nothing() {
    let (key_a, key_b) = (key_of(0x95), key_of(0x97));
    let (transit, port) = transit_listener(attach_seed(0x96)).await;
    let (hits_a, hits_b) = (Arc::default(), Arc::default());
    // A admits some other key; B admits A.
    let of_b = Allowlist::new(&[key_a]).expect("B's allowlist builds");
    let mut a = punching_server(0x95, port, allow_of(0x9f), &hits_a).await;
    let mut b = punching_server(0x97, port, of_b, &hits_b).await;
    let (_silent, silent_address) = silent_candidate();
    let stack_a = a.role.attached_stack().expect("A's attach stack");
    let stack_b = b.role.attached_stack().expect("B's attach stack");
    let bridge_a = stack_a.resources.ygg_bridge().expect("A's bridge");
    let mut to_b = started(stack_a, key_a, key_b, vec![silent_address]).await;
    let mut to_a = started(stack_b, key_b, key_a, vec![silent_address]).await;
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let case = async {
            // B dials first: once A has dialed B, B's endpoint knows A's address, reaches it
            // beside the punch and is refused there instead.
            let error = timeout(OPEN_BOUND, to_a.open())
                .await
                .expect("the open answers within the bound")
                .expect_err("A answers no offer of B");
            assert!(unreachable_failure(&error), "{error:?}");
            echoed(opened(&to_b).await, key_a).await;
            let held = PunchChannel::open(&bridge_a, *key_b.as_bytes()).await;
            assert!(
                matches!(held, Err(DatagramError::AlreadyRegistered)),
                "A's claim holds the link of B"
            );
            // The end of A's lane releases the claim, and with it the registration.
            stopped(&mut to_b).await;
            let released = async {
                while PunchChannel::open(&bridge_a, *key_b.as_bytes())
                    .await
                    .is_err()
                {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            timeout(WAIT, released).await.expect("the link is released");
            stopped(&mut to_a).await;
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    assert_eq!(hits_a.load(Ordering::SeqCst), 0, "A served nobody");
    assert_eq!(hits_b.load(Ordering::SeqCst), 1, "B served A once");
    drop(bridge_a);
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_punched_dial_that_the_peer_refuses_answers_access_denied() {
    let (key_a, key_b) = (key_of(0x99), key_of(0x9b));
    let (transit, port) = transit_listener(attach_seed(0x9a)).await;
    let (hits_a, hits_b) = (Arc::default(), Arc::default());
    let of_a = Allowlist::new(&[key_b]).expect("A's allowlist builds");
    // B still answers A's Offer, but A has moved and gets no data session.
    let of_b = Allowlist::new(&[key_a]).expect("B's allowlist builds");
    let offer = RotationOffer {
        rotation_id: [1; 16],
        target: key_of(0x9d),
        window_end: 0,
    };
    of_b.restore_rotation(key_a, offer, RotationPhase::Moved, 0)
        .expect("A is marked moved");
    let mut a = punching_server(0x99, port, of_a, &hits_a).await;
    let mut b = punching_server(0x9b, port, of_b, &hits_b).await;
    let (_silent, silent_address) = silent_candidate();
    let stack_a = a.role.attached_stack().expect("A's attach stack");
    let mut to_b = started(stack_a, key_a, key_b, vec![silent_address]).await;
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let case = async {
            let refused = timeout(OPEN_BOUND, to_b.open())
                .await
                .expect("the denial answers within the bound")
                .expect_err("B refuses A");
            assert!(matches!(&refused, SdkError::AccessDenied), "{refused:?}");
            stopped(&mut to_b).await;
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    assert_eq!(
        hits_b.load(Ordering::SeqCst),
        0,
        "B's handler was not reached"
    );
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}

/// A public address by scope; it is never dialed for real.
const PUBLIC: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 40_000);

/// A port whose [`PUBLIC`] address stays silent: its dial ends only when the attempt cuts it,
/// and no packet goes to it. Every other address is dialed for real.
#[derive(Clone)]
struct SilentPublic {
    dial: NativeDial,
    dialed: Arc<AtomicUsize>,
}

impl NativePort for SilentPublic {
    type Slot = DialSlot;

    fn reserve(&self) -> Result<DialSlot, NetworkError> {
        self.dial.reserve()
    }

    async fn dial_native(
        &self,
        slot: &DialSlot,
        peer: PublicKey,
        address: SocketAddr,
    ) -> Result<Session, NetworkError> {
        if address == PUBLIC {
            self.dialed.fetch_add(1, Ordering::SeqCst);
            return std::future::pending().await;
        }
        self.dial.dial_native(slot, peer, address).await
    }

    fn probes(&self) -> ProbeHandle {
        NativePort::probes(&self.dial)
    }

    fn bound(&self) -> SocketAddr {
        NativePort::bound(&self.dial)
    }

    fn carrier(&self) -> Option<&Arc<SignaledEndpoint>> {
        None
    }
}

/// What a lane that looked up [`PUBLIC`] alone gives its dialer.
fn public_lane() -> LaneDial {
    LaneDial {
        addresses: vec![PUBLIC].into(),
        refusals: tokio::sync::watch::channel(None).0,
        denied: false,
        informed: false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lane_whose_public_address_stays_silent_still_punches() {
    let (key_a, key_b) = (key_of(0xa1), key_of(0xa3));
    let (transit, port) = transit_listener(attach_seed(0xa2)).await;
    let (hits_a, hits_b) = (Arc::default(), Arc::default());
    let of_a = Allowlist::new(&[key_b]).expect("A's allowlist builds");
    let of_b = Allowlist::new(&[key_a]).expect("B's allowlist builds");
    let mut a = punching_server(0xa1, port, of_a, &hits_a).await;
    let mut b = punching_server(0xa3, port, of_b, &hits_b).await;
    let stack_a = a.role.attached_stack().expect("A's attach stack");
    let claim = stack_a.desk.as_ref().expect("A's desk").claim(key_b);
    let dialed = Arc::new(AtomicUsize::new(0));
    let silent = SilentPublic {
        dial: stack_a.dial.clone(),
        dialed: Arc::clone(&dialed),
    };
    let native = NativeDialer::attached(
        silent,
        key_b.to_iroh(),
        stack_a.resources.clone(),
        public_lane(),
        Some(claim.link()),
    );
    // The owner of a lane, under the lane's own schedule.
    let mut owner = StandbyOwner::new(
        native,
        MissingYggDialer,
        Mode::Signal,
        PolicyConfig::default(),
    )
    .expect("the default path policy is valid");
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let case = async {
            let found = async {
                while owner.route().is_none() {
                    owner
                        .follow_observing_route(|_| {})
                        .await
                        .expect("the lane punches before its attempts are spent");
                }
            };
            timeout(OPEN_BOUND, found)
                .await
                .expect("the lane finds a route");
            let Some(Route::Native(link)) = owner.route() else {
                panic!("a native route");
            };
            let stream = timeout(WAIT, link.open_stream())
                .await
                .expect("the stream opens in time")
                .expect("the stream opens");
            exchanged(stream, key_a).await;
            drop(link);
            owner.close().await.expect("the owner closes");
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    assert!(
        dialed.load(Ordering::SeqCst) >= 1,
        "the public address was dialed first"
    );
    assert_eq!(hits_b.load(Ordering::SeqCst), 1, "B served A once");
    drop((owner, claim, stack_a));
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}

/// With a punch link the first attempt cuts the silent public address and punches, the next
/// gives it the whole deadline, and the third leaves it out and punches. A dialer that did not
/// pass the link on to the direct phase would punch once, and dial [1, 1, 2].
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_address_sits_out_one_attempt_and_only_under_a_punch_link() {
    let key_b = key_of(0xa9);
    let (mut role_a, config_a, transit_a, _bootstrap_a) =
        start_live_role(0xa5, 0xa6, allow_of(0xaf), None).await;
    let stack = role_a.attached_stack().expect("the attach stack");
    for (punching, expected) in [(true, [1, 2, 2]), (false, [1, 2, 3])] {
        // No owner serves this desk: every Offer is refused and no Answer comes.
        let desk = DeskHandle::default();
        let claim = desk.claim(key_b);
        let dialed = Arc::new(AtomicUsize::new(0));
        let silent = SilentPublic {
            dial: stack.dial.clone(),
            dialed: Arc::clone(&dialed),
        };
        let mut dialer = NativeDialer::attached(
            silent,
            key_b.to_iroh(),
            stack.resources.clone(),
            public_lane(),
            punching.then(|| claim.link()),
        );
        let mut seen = [0; 3];
        for count in &mut seen {
            let deadline = Instant::now() + Duration::from_secs(3);
            let attempt = timeout(WAIT, dialer.dial(deadline))
                .await
                .expect("the attempt ends");
            assert!(attempt.is_err(), "nobody answers");
            *count = dialed.load(Ordering::SeqCst);
        }
        assert_eq!(seen, expected, "punching: {punching}");
        // Only the attempts that had time to punch took an epoch.
        let next = claim.link().next_epoch();
        assert_eq!(next, if punching { 3 } else { 1 }, "punching: {punching}");
    }
    drop(stack);
    timeout(CLOSE_BUDGET, role_a.shutdown())
        .await
        .expect("A closes within the budget")
        .expect("A closes cleanly");
    assert_binds_released(&config_a);
    transit_closed(transit_a).await;
}

/// A port whose native dials all fail at once: a session can only come from a hit.
#[derive(Clone)]
struct Unreachable(NativeDial);

impl NativePort for Unreachable {
    type Slot = DialSlot;

    fn reserve(&self) -> Result<DialSlot, NetworkError> {
        self.0.reserve()
    }

    async fn dial_native(
        &self,
        _: &DialSlot,
        _: PublicKey,
        _: SocketAddr,
    ) -> Result<Session, NetworkError> {
        Err(NetworkError::Deadline)
    }

    fn probes(&self) -> ProbeHandle {
        NativePort::probes(&self.0)
    }

    fn bound(&self) -> SocketAddr {
        NativePort::bound(&self.0)
    }

    fn carrier(&self) -> Option<&Arc<SignaledEndpoint>> {
        None
    }
}

/// A loopback socket for one end of a scripted hit.
async fn hit_socket() -> (tokio::net::UdpSocket, SocketAddrV4) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("the hit socket binds");
    let Ok(SocketAddr::V4(address)) = socket.local_addr() else {
        panic!("a loopback IPv4 address");
    };
    (socket, address)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_punch_runs_the_trial_whose_hit_becomes_the_session_of_both_servers() {
    let (key_a, key_b) = (key_of(0xc1), key_of(0xc3));
    let (transit, port) = transit_listener(attach_seed(0xc2)).await;
    let (hits_a, hits_b) = (Arc::default(), Arc::default());
    let of_a = Allowlist::new(&[key_b]).expect("A's allowlist builds");
    let of_b = Allowlist::new(&[key_a]).expect("B's allowlist builds");
    let mut a = punching_server(0xc1, port, of_a, &hits_a).await;
    let mut b = punching_server(0xc3, port, of_b, &hits_b).await;
    let stack_a = a.role.attached_stack().expect("A's attach stack");
    let stack_b = b.role.attached_stack().expect("B's attach stack");
    let ((socket_a, address_a), (socket_b, address_b)) = (hit_socket().await, hit_socket().await);
    let world_a = TrialWorld::new(Role::Hard, socket_a, Some(address_b));
    let world_b = TrialWorld::new(Role::Easy, socket_b, Some(address_a));
    stack_a.resources.set_trial_world(Arc::clone(&world_a));
    stack_b.resources.set_trial_world(Arc::clone(&world_b));
    let desk_a = stack_a.desk.clone().expect("A's desk");
    let desk_b = stack_b.desk.clone().expect("B's desk");
    let claim = desk_a.claim(key_b);
    let mut dialer = NativeDialer::attached(
        Unreachable(stack_a.dial.clone()),
        key_b.to_iroh(),
        stack_a.resources.clone(),
        public_lane(),
        Some(claim.link()),
    );
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let case = async {
            let found = async {
                loop {
                    let deadline = Instant::now() + Duration::from_secs(10);
                    if let Ok(session) = dialer.dial(deadline).await {
                        break session;
                    }
                    // The hit wakes this; the pause only paces a punch that got no Answer.
                    let _ = timeout(Duration::from_secs(1), dialer.ready()).await;
                }
            };
            let session = timeout(OPEN_BOUND, found)
                .await
                .expect("the trial's hit becomes a session");
            let stream = timeout(WAIT, session.open_stream())
                .await
                .expect("the stream opens in time")
                .expect("the stream opens");
            exchanged(stream, key_a).await;
            session.close();
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    assert!(world_a.spent() && world_b.spent(), "both halves ran");
    assert_eq!(hits_b.load(Ordering::SeqCst), 1, "B served A once");
    let now = Instant::now();
    assert_eq!(
        desk_a.book().offer(*key_b.as_bytes(), now).err(),
        Some("cooldown"),
        "A booked the trial it offered"
    );
    assert_eq!(
        desk_b.book().offer(*key_a.as_bytes(), now).err(),
        Some("cooldown"),
        "B booked the trial it answered"
    );
    dialer.close().await.expect("the dialer closes");
    drop((dialer, claim, desk_a, desk_b, stack_a, stack_b));
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}

// One thread: a task that is aborted but not joined cannot be dropped before the check.
#[tokio::test]
async fn a_stopped_lane_leaves_no_trial_task_and_no_socket() {
    let (key_a, key_b) = (key_of(0xc5), key_of(0xc7));
    let (transit, port) = transit_listener(attach_seed(0xc6)).await;
    let of_a = Allowlist::new(&[key_b]).expect("A's allowlist builds");
    let of_b = Allowlist::new(&[key_a]).expect("B's allowlist builds");
    let mut a = punching_server(0xc5, port, of_a, &Arc::default()).await;
    let mut b = punching_server(0xc7, port, of_b, &Arc::default()).await;
    // Link-local: the lane probes nothing, so its punch fails at once with time to offer.
    let native_b = loopback_of(b.role.native_addr().expect("B's native address"));
    set_punch_candidates_for_tests(
        native_b.port(),
        vec![SocketAddr::from((Ipv4Addr::new(169, 254, 1, 1), 9))],
    );
    let stack_a = a.role.attached_stack().expect("A's attach stack");
    let stack_b = b.role.attached_stack().expect("B's attach stack");
    let world_a = TrialWorld::new(Role::Hard, hit_socket().await.0, None);
    let world_b = TrialWorld::new(Role::Easy, hit_socket().await.0, None);
    stack_a.resources.set_trial_world(Arc::clone(&world_a));
    stack_b.resources.set_trial_world(Arc::clone(&world_b));
    let (_silent, silent_address) = silent_candidate();
    let role = AttachedRole::new(stack_a, key_b, vec![silent_address].into());
    let (requests, inbox) = tokio::sync::mpsc::channel(1);
    let (reply, _answer) = tokio::sync::oneshot::channel();
    assert!(requests.try_send(reply).is_ok(), "the open is queued");
    let (stop, stopping) = tokio::sync::oneshot::channel::<()>();
    let stopping = async {
        let _ = stopping.await;
    };
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let mut lane = std::pin::pin!(role.run(
            inbox,
            tokio::sync::mpsc::channel(1).1,
            stopping,
            watch::channel(None).0,
            watch::channel((None, Vec::new())).0,
        ));
        let case = async {
            let running = async {
                world_a.started.notified().await;
                world_b.started.notified().await;
            };
            tokio::select! {
                () = lane.as_mut() => panic!("the lane ended early"),
                started = timeout(OPEN_BOUND, running) => started.expect("both trials run"),
            }
            // The case, the composition and the trial hold the world.
            assert_eq!(Arc::strong_count(&world_a), 3);
            stop.send(()).expect("the lane listens");
            timeout(CLOSE_BUDGET, lane.as_mut())
                .await
                .expect("the lane stops within the budget");
            assert_eq!(Arc::strong_count(&world_a), 2, "the trial is gone");
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}
