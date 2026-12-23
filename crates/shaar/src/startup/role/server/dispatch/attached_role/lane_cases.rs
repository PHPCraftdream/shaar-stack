// The attached lane on the real native stack (PDN-1): what it takes of A's one admission
// pool while it dials, its answer to a peer that refused it and what a removal by its own
// side leaves. Included into a module of `attached_role_cases.rs`, so no inner doc comment
// is allowed here.

use tokio::net::UdpSocket;

use crate::network::{KeyAccess, NetworkError};
use crate::path::Dialer;
use crate::startup::facade::{OpenedStream, RunningServer, SessionClose};
use crate::startup::role::dialers::LaneYgg;
use crate::startup::role::server::dispatch::attached::AttachedStack;

use super::standby_cases::{
    LONG, closed, connected, echoed, key_of, replied, seed, served, standing, transit_closed,
};
use super::*;

/// One Direct Server that admits `allowed`, and its loopback address.
async fn direct_server(tag: u8, allowed: PeerKey) -> (RunningServer, SocketAddr) {
    let replying = replying_handler(Arc::default());
    let server = Server::builder(Identity::from_seed(attach_seed(tag)))
        .allow(AllowList::new([allowed]).expect("the allowlist builds"))
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .handler(move |peer: PeerKey, stream: ServiceStream| replying(peer, stream))
        .build()
        .expect("the direct destination Server builds");
    let running = timeout(START_BUDGET, server.start())
        .await
        .expect("the destination starts within the budget")
        .expect("the destination starts");
    let address = loopback_of(running.local_addr().expect("a bound address"));
    (running, address)
}

pub(super) async fn started(
    stack: AttachedStack,
    own: PeerKey,
    peer: PeerKey,
    addresses: Vec<SocketAddr>,
) -> AttachedClient {
    timeout(WAIT, AttachedClient::start(stack, own, peer, addresses))
        .await
        .expect("the attached role starts within the budget")
        .expect("the attached role starts")
}

pub(super) async fn stopped(client: &mut AttachedClient) {
    client.request_stop();
    let joined = timeout(CLOSE_BUDGET, client.wait())
        .await
        .expect("the attached role joins within the budget");
    assert!(
        joined.is_ok(),
        "the attached role stops cleanly: {joined:?}"
    );
}

/// One request and its whole reply, so the handler has finished its stream.
async fn exchange(opened: OpenedStream) {
    let mut stream = opened.into_stream();
    let io = async {
        stream.write_all(b"lane").await.expect("the request write");
        stream.shutdown().await.expect("the request finish");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.expect("reply read");
        reply
    };
    let reply = timeout(WAIT, io).await.expect("the exchange finishes");
    assert!(reply.ends_with(b"|lane"), "an exact reply");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_free_slot_is_enough_for_a_dial_whose_first_candidate_is_silent() {
    let key_a = PeerKey::of(&Identity::from_seed(attach_seed(0x71)));
    let key_b = PeerKey::of(&Identity::from_seed(attach_seed(0x73)));
    let (server_b, address_b) = direct_server(0x73, key_a).await;
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("the silent candidate binds");
    let silent_address = silent.local_addr().expect("the silent candidate address");
    let (mut role_a, config_a, transit_a, _bootstrap_a) =
        start_live_role(0x71, 0x72, allow_of(0x7f), None).await;
    let stack_a = role_a.attached_stack().expect("the attach stack");
    let slots_a = role_a.admission_slots_for_tests().expect("A's pool");
    let taken: Vec<_> = (0..3)
        .map(|_| slots_a.try_admit().expect("a free slot"))
        .collect();
    let mut attached = started(stack_a, key_a, key_b, vec![silent_address, address_b]).await;
    let opened = timeout(OPEN_BOUND, attached.open())
        .await
        .expect("the open answers within the bound")
        .expect("the second candidate connects beside the silent one");
    assert_eq!(opened.path(), StreamPath::Native);
    assert_eq!(slots_a.available_permits(), 0, "the session holds the slot");
    exchange(opened).await;
    stopped(&mut attached).await;
    drop(taken);
    assert_eq!(slots_a.available_permits(), 4);
    timeout(CLOSE_BUDGET, role_a.shutdown())
        .await
        .expect("A closes within the budget")
        .expect("A closes cleanly");
    assert_binds_released(&config_a);
    timeout(CLOSE_BUDGET, server_b.shutdown())
        .await
        .expect("B closes within the budget")
        .expect("B closes cleanly");
    timeout(CLOSE_BUDGET, transit_a.close())
        .await
        .expect("transit A closes within the budget")
        .expect("transit A closes cleanly");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pool_at_its_limit_answers_capacity_and_the_next_open_dials_again() {
    let key_a = PeerKey::of(&Identity::from_seed(attach_seed(0x75)));
    let key_b = PeerKey::of(&Identity::from_seed(attach_seed(0x77)));
    let (server_b, address_b) = direct_server(0x77, key_a).await;
    let (mut role_a, config_a, transit_a, _bootstrap_a) =
        start_live_role(0x75, 0x76, allow_of(0x7f), None).await;
    let stack_a = role_a.attached_stack().expect("the attach stack");
    let slots_a = role_a.admission_slots_for_tests().expect("A's pool");
    let taken: Vec<_> = (0..4)
        .map(|_| slots_a.try_admit().expect("a free slot"))
        .collect();
    let mut attached = started(stack_a, key_a, key_b, vec![address_b]).await;
    let refused = timeout(OPEN_BOUND, attached.open())
        .await
        .expect("the refusal answers within the bound")
        .expect_err("a full pool refuses the dial");
    assert!(
        matches!(&refused, SdkError::Forward(ForwardError::Capacity)),
        "{refused:?}"
    );
    drop(taken);
    let opened = timeout(OPEN_BOUND, attached.open())
        .await
        .expect("the open answers within the bound")
        .expect("a free pool admits the dial");
    exchange(opened).await;
    stopped(&mut attached).await;
    assert_eq!(slots_a.available_permits(), 4);
    timeout(CLOSE_BUDGET, role_a.shutdown())
        .await
        .expect("A closes within the budget")
        .expect("A closes cleanly");
    assert_binds_released(&config_a);
    timeout(CLOSE_BUDGET, server_b.shutdown())
        .await
        .expect("B closes within the budget")
        .expect("B closes cleanly");
    timeout(CLOSE_BUDGET, transit_a.close())
        .await
        .expect("transit A closes within the budget")
        .expect("transit A closes cleanly");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lanes_dialing_at_once_leave_room_for_an_inbound_session() {
    let key_a = PeerKey::of(&Identity::from_seed(attach_seed(0x79)));
    let (mut role_a, config_a, transit_a, _bootstrap_a) =
        start_live_role(0x79, 0x7a, allow_of(0x7e), None).await;
    let stack_a = role_a.attached_stack().expect("the attach stack");
    let slots_a = role_a.admission_slots_for_tests().expect("A's pool");
    // Three lanes of two silent candidates each, over a pool of four.
    let mut clients = Vec::new();
    let mut silent = Vec::new();
    for tag in [0x7b, 0x7c, 0x7d] {
        let first = UdpSocket::bind("127.0.0.1:0").await.expect("a candidate");
        let second = UdpSocket::bind("127.0.0.1:0").await.expect("a candidate");
        let addresses = vec![
            first.local_addr().expect("its address"),
            second.local_addr().expect("its address"),
        ];
        let destination = PeerKey::of(&Identity::from_seed(attach_seed(tag)));
        clients.push(started(stack_a.clone(), key_a, destination, addresses).await);
        silent.extend([first, second]);
    }
    {
        let mut opens: Vec<_> = clients
            .iter()
            .map(|client| Box::pin(client.open()))
            .collect();
        for open in &mut opens {
            assert!(futures::poll!(open.as_mut()).is_pending());
        }
        let mut datagram = [0_u8; 2048];
        for socket in &silent {
            timeout(WAIT, socket.recv_from(&mut datagram))
                .await
                .expect("every candidate of every lane is dialed")
                .expect("a datagram arrives");
        }
        assert!(slots_a.try_admit().is_ok(), "an inbound session still fits");
    }
    for client in &mut clients {
        stopped(client).await;
    }
    assert_eq!(slots_a.available_permits(), 4);
    timeout(CLOSE_BUDGET, role_a.shutdown())
        .await
        .expect("A closes within the budget")
        .expect("A closes cleanly");
    assert_binds_released(&config_a);
    timeout(CLOSE_BUDGET, transit_a.close())
        .await
        .expect("transit A closes within the budget")
        .expect("transit A closes cleanly");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_to_a_peer_that_removed_the_caller_answers_access_denied() {
    let key_a = PeerKey::of(&Identity::from_seed(attach_seed(0x81)));
    let key_b = PeerKey::of(&Identity::from_seed(attach_seed(0x83)));
    let (server_b, address_b) = direct_server(0x83, key_a).await;
    let (mut role_a, config_a, transit_a, _bootstrap_a) =
        start_live_role(0x81, 0x82, allow_of(0x8f), None).await;
    let stack_a = role_a.attached_stack().expect("the attach stack");
    let slots_a = role_a.admission_slots_for_tests().expect("A's pool");
    let mut attached = started(stack_a, key_a, key_b, vec![address_b]).await;
    let opened = timeout(OPEN_BOUND, attached.open())
        .await
        .expect("the open answers within the bound")
        .expect("B admits A");
    exchange(opened).await;
    server_b
        .control()
        .remove_key(key_a, SessionClose::CloseLive)
        .expect("B removes A");
    // The first open may meet the closed session, the second dials B again.
    for round in 0..2 {
        let refused = timeout(OPEN_BOUND, attached.open())
            .await
            .expect("the denial answers within the bound")
            .expect_err("B refuses A");
        assert!(
            matches!(&refused, SdkError::Forward(ForwardError::AccessDenied)),
            "round {round}: {refused:?}"
        );
    }
    stopped(&mut attached).await;
    assert_eq!(slots_a.available_permits(), 4);
    timeout(CLOSE_BUDGET, role_a.shutdown())
        .await
        .expect("A closes within the budget")
        .expect("A closes cleanly");
    assert_binds_released(&config_a);
    timeout(CLOSE_BUDGET, server_b.shutdown())
        .await
        .expect("B closes within the budget")
        .expect("B closes cleanly");
    timeout(CLOSE_BUDGET, transit_a.close())
        .await
        .expect("transit A closes within the budget")
        .expect("transit A closes cleanly");
}

/// Turns red if an open issued as the native path dies takes the dead link and fails with it,
/// or if the standby does not serve it within the failover criterion of 10 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_issued_as_the_native_path_dies_is_served_by_the_standby_in_time() {
    const FAILOVER: Duration = Duration::from_secs(10);
    let (key_a, key_b) = (key_of(53), key_of(55));
    let (transit, port) = transit_listener(seed(54)).await;
    let of_a = Allowlist::new(&[key_b]).expect("A's allowlist builds");
    let of_b = Allowlist::new(&[key_a]).expect("B's allowlist builds");
    let mut a = standing(53, port, of_a).await;
    let mut b = standing(55, port, of_b).await;
    let stack_a = a.role.attached_stack().expect("A's attach stack");
    // The Yggdrasil route is up before the block: a standby dial that fails while it settles
    // is made again only after a pause.
    let reached = stack_a
        .resources
        .ygg_bridge_probe_for_tests(*key_b.as_bytes(), WAIT);
    timeout(WAIT, reached)
        .await
        .expect("the probe ends in time")
        .expect("B answers over Yggdrasil");
    let dial = stack_a.standby.clone().expect("a payload endpoint");
    let mut to_b = started(stack_a, key_a, key_b, vec![b.gate.address]).await;
    let native = b
        .role
        .native_packet_gate_for_tests()
        .expect("B's native gate");
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let case = async {
            let before = echoed(&to_b, key_a).await;
            assert_eq!(before, StreamPath::Native, "the lane is on the direct path");
            // The standby's own route carries a stream before the block: no settling dial is
            // left to spend the criterion on.
            let claim = dial.claim(key_b.to_iroh());
            let proved = connected(&dial, key_b).await;
            served(&proved, key_a).await;
            drop((proved, claim));
            // The gate, and every other native route to B's socket.
            b.gate.block();
            native.set_blocked(true);
            let blocked = tokio::time::Instant::now();
            let opened = timeout(FAILOVER, to_b.open()).await.unwrap_or_else(|_| {
                let counts = native.counts();
                panic!(
                    "failover open: no answer after {:?}, gate {counts:?}",
                    blocked.elapsed()
                )
            });
            let opened = opened.unwrap_or_else(|error| {
                panic!("failover open: {error:?} after {:?}", blocked.elapsed())
            });
            let path = opened.path();
            assert_eq!(
                path,
                StreamPath::YggdrasilStandby,
                "failover open after {:?}",
                blocked.elapsed()
            );
            let mut stream = opened.into_stream();
            let exchange = async {
                stream.write_all(b"failover").await.expect("request write");
                replied(stream, key_a, "failover").await;
            };
            let left = FAILOVER.saturating_sub(blocked.elapsed());
            timeout(left, exchange).await.unwrap_or_else(|_| {
                panic!("failover echo: not whole after {:?}", blocked.elapsed())
            });
            assert!(native.counts()[3] > 0, "native datagrams were dropped");
            stopped(&mut to_b).await;
            // B closes over its own socket.
            native.set_blocked(false);
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    drop(dial);
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}

/// Turns red if a removal on the dialing side, without or with `CloseLive`, cuts the native
/// session that its lane dialed or refuses the next stream over it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_by_the_dialing_side_leaves_the_native_session_of_its_lane() {
    let key_a = PeerKey::of(&Identity::from_seed(attach_seed(0x85)));
    let key_b = PeerKey::of(&Identity::from_seed(attach_seed(0x87)));
    let (server_b, address_b) = direct_server(0x87, key_a).await;
    let of_a = Allowlist::new(&[key_b]).expect("A's allowlist builds");
    let table = of_a.clone();
    let (mut role_a, config_a, transit_a, _bootstrap_a) =
        start_live_role(0x85, 0x86, of_a, None).await;
    let stack_a = role_a.attached_stack().expect("the attach stack");
    let slots_a = role_a.admission_slots_for_tests().expect("A's pool");
    let mut attached = started(stack_a, key_a, key_b, vec![address_b]).await;
    // Kept sessions first; the second call asks to close those of the same key.
    for close_live in [false, true] {
        let opened = timeout(OPEN_BOUND, attached.open())
            .await
            .expect("the open answers within the bound")
            .expect("the lane reaches B");
        assert_eq!(opened.path(), StreamPath::Native);
        let mut held = opened.into_stream();
        table.remove(key_b, close_live).expect("A removes B");
        held.write_all(b"held").await.expect("request write");
        replied(held, key_a, "held").await;
        assert_eq!(echoed(&attached, key_a).await, StreamPath::Native);
        assert_eq!(slots_a.available_permits(), 3, "the one session stays");
    }
    stopped(&mut attached).await;
    assert_eq!(slots_a.available_permits(), 4);
    timeout(CLOSE_BUDGET, role_a.shutdown())
        .await
        .expect("A closes within the budget")
        .expect("A closes cleanly");
    assert_binds_released(&config_a);
    timeout(CLOSE_BUDGET, server_b.shutdown())
        .await
        .expect("B closes within the budget")
        .expect("B closes cleanly");
    timeout(CLOSE_BUDGET, transit_a.close())
        .await
        .expect("transit A closes within the budget")
        .expect("transit A closes cleanly");
}

/// The fallback dialer of a lane keeps the peer's denial; a key that its own Server does
/// not admit is no denial of the peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lane_fallback_that_the_peer_denies_dials_no_more() {
    let (key_a, key_b) = (key_of(71), key_of(73));
    let (transit, port) = transit_listener(seed(72)).await;
    let of_a = Allowlist::new(&[key_b]).expect("A's allowlist builds");
    let of_b = Allowlist::new(&[key_a]).expect("B's allowlist builds");
    let (table_a, table_b) = (of_a.clone(), of_b.clone());
    let mut a = standing(71, port, of_a).await;
    let mut b = standing(73, port, of_b).await;
    let dial_a = a.role.attached_stack().expect("A's stack").standby;
    let dial_a = dial_a.expect("A's payload endpoint");
    let claim = dial_a.claim(key_b.to_iroh());
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let case = async {
            let (refusals, told) = tokio::sync::watch::channel(None);
            let lane = || LaneYgg::new(Some(dial_a.clone()), key_b.to_iroh(), refusals.clone());
            let deadline = || tokio::time::Instant::now() + LONG;
            // B answers a refused key only while a session of it lives.
            let session = connected(&dial_a, key_b).await;
            served(&session, key_a).await;
            table_a
                .set_access(key_b, KeyAccess::Refused)
                .expect("B is refused by A");
            let mut own = lane();
            assert!(own.dial(deadline()).await.is_err());
            assert!(!own.denied(), "A's own table refused, not B");
            assert_eq!(*told.borrow(), None);
            table_a
                .set_access(key_b, KeyAccess::Active)
                .expect("B is admitted again");
            table_b
                .set_access(key_a, KeyAccess::Refused)
                .expect("A is refused by B");
            let mut denied = lane();
            if let Ok(session) = denied.dial(deadline()).await {
                denied.lost(&session).await;
            }
            assert!(denied.denied());
            assert_eq!(*told.borrow(), Some(NetworkError::AccessDenied));
            drop(session);
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    drop((claim, dial_a));
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}
