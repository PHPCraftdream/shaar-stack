// Lanes punch over the desk (PDN-2): two composed Servers on ONE loopback transit, whose
// lanes are given only a silent direct candidate, so a session can only come from the punch.
// Included into a module of `attached_role_cases.rs`, so no inner doc comment is allowed here.

use shaar_ygg::DatagramError;

use crate::network::signaling::punch::PunchChannel;
use crate::network::{RotationOffer, RotationPhase};
use crate::startup::facade::OpenedStream;
use crate::startup::role::dialers::{LaneDial, NativeDialer};
use crate::startup::role::server_close::set_punch_candidates_for_tests;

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

/// One request and its exact reply: the handler saw `own` and the payload.
async fn echoed(opened: OpenedStream, own: PeerKey) {
    assert_eq!(opened.path(), StreamPath::Native);
    let mut stream = opened.into_stream();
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
    };
    let dialer = NativeDialer::attached(
        stack_a.dial.clone(),
        key_b.to_iroh(),
        stack_a.resources.clone(),
        lane,
        None,
    );
    assert!(!dialer.has_trial(), "a lane runs no birthday trial");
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
            let admitted = async { echoed(opened(&to_b).await, key_a).await };
            let unanswered = timeout(OPEN_BOUND, to_a.open());
            let ((), refused) = tokio::join!(admitted, unanswered);
            let error = refused
                .expect("the open answers within the bound")
                .expect_err("A answers no offer of B");
            assert!(unreachable_failure(&error), "{error:?}");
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
            assert!(
                matches!(&refused, SdkError::Forward(ForwardError::AccessDenied)),
                "{refused:?}"
            );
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
