// Lanes stand by over Yggdrasil (PDN-3): composed Servers in `standby` on ONE loopback transit.
// A lane is given only a gate in front of its peer's native socket, which the case blocks and
// opens, and the punch of the peer answers a silent address, so nothing goes round the gate.
// Included into a module of `attached_role_cases.rs`, so no inner doc comment is allowed here.

use tokio::sync::mpsc;

use crate::network::{AdmissionSlots, KeyAccess, NativeGate, NetworkError, Session, YggDial};
use crate::startup::resources::hidden_home;
use crate::startup::role::server_close::set_punch_candidates_for_tests;

use super::lane_cases::{started, stopped};
use super::*;

/// The session limit of every Server here.
pub(super) const LIMIT: usize = 8;

/// The bound of a wait that a close frame ends. A lost one leaves it to the idle timeout of
/// a Yggdrasil session, about 30 s, so the bound is above it; a large transfer of a debug
/// build has it too.
pub(super) const LONG: Duration = WAIT.saturating_mul(3);

/// The seeds of this file alone: an Yggdrasil key is used once in the test process.
pub(super) fn seed(tag: u8) -> [u8; 32] {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"pdn3");
    seed
}

pub(super) fn key_of(tag: u8) -> PeerKey {
    PeerKey::of(&Identity::from_seed(seed(tag)))
}

/// One composed Server in `standby`, with the gate that stands for its native path.
pub(super) struct Standing {
    pub(super) role: ServerRole,
    config: ServerConfig,
    pub(super) gate: NativeGate,
    hits: Arc<AtomicUsize>,
    pub(super) slots: AdmissionSlots,
    _silent: std::net::UdpSocket,
    _bootstrap: std::net::UdpSocket,
}

pub(super) async fn standing(tag: u8, transit_port: u16, allow: Allowlist) -> Standing {
    let hits = Arc::new(AtomicUsize::new(0));
    let handler = replying_handler(Arc::clone(&hits));
    standing_with(tag, transit_port, allow, handler, hits).await
}

async fn standing_with(
    tag: u8,
    transit_port: u16,
    allow: Allowlist,
    handler: StreamHandler,
    hits: Arc<AtomicUsize>,
) -> Standing {
    hidden_home::hide(PeerKey::of(&Identity::from_seed(seed(tag))));
    let (bootstrap, bootstrap_address) = silent_udp_bootstrap();
    let text = format!(
        "target: 127.0.0.1:9\npublish_address: off\nfallback: standby\nnetwork: {{\n    \
         mainline: {{\n        bind: {}\n        bootstrap: [\n            {bootstrap_address}\n        \
         ]\n    }}\n    signaling: {{\n        bind: {}\n    }}\n    ygg: {{\n        peers: [\n            \
         tcp://127.0.0.1:{transit_port}\n        ]\n    }}\n}}\n",
        reserved_udp_bind(),
        reserved_tcp_bind(),
    );
    let config = ServerConfig::from_text(&text, &ServerOverrides::default())
        .expect("the standby server config parses");
    let mut role = ServerRole::new(
        config.clone(),
        &Identity::from_seed(seed(tag)),
        allow,
        Limits::new(LIMIT).expect("fixture limits"),
        RoleOptions::default(),
    )
    .expect("the composed server role builds")
    .with_handler(handler);
    timeout(START_BUDGET, role.start())
        .await
        .expect("the composed server role starts within the budget")
        .expect("the composed server role goes live");
    let native = loopback_of(role.native_addr().expect("a native address"));
    let slots = role.admission_slots_for_tests().expect("the pool");
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("the silent candidate binds");
    let silent_address = silent.local_addr().expect("the silent candidate address");
    set_punch_candidates_for_tests(native.port(), vec![silent_address]);
    Standing {
        role,
        config,
        gate: NativeGate::start(native).await,
        hits,
        slots,
        _silent: silent,
        _bootstrap: bootstrap,
    }
}

pub(super) async fn closed(mut server: Standing) {
    timeout(CLOSE_BUDGET, server.role.shutdown())
        .await
        .expect("the Server closes within the budget")
        .expect("the Server closes cleanly");
    assert_binds_released(&server.config);
    server.gate.stop().await;
}

pub(super) async fn transit_closed(transit: YggTransport) {
    timeout(CLOSE_BUDGET, transit.close())
        .await
        .expect("the transit closes within the budget")
        .expect("the transit closes cleanly");
}

/// Reads the whole reply of a finished request and compares it exactly.
pub(super) async fn replied(mut stream: ServiceStream, own: PeerKey, request: &str) {
    let io = async {
        stream.shutdown().await.expect("the request finish");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.expect("reply read");
        reply
    };
    let reply = timeout(WAIT, io).await.expect("the exchange finishes");
    assert_eq!(
        reply,
        format!("{own}|{request}").into_bytes(),
        "an exact payload"
    );
}

/// One open with its exact exchange; answers the path that carried it.
pub(super) async fn echoed(client: &AttachedClient, own: PeerKey) -> StreamPath {
    let opened = timeout(OPEN_BOUND, client.open())
        .await
        .expect("the open answers within the bound")
        .expect("the lane reaches the destination");
    let path = opened.path();
    let mut stream = opened.into_stream();
    stream.write_all(b"standby").await.expect("request write");
    replied(stream, own, "standby").await;
    path
}

/// Polls a condition that announces nothing, under the bound.
pub(super) async fn until(what: &str, holds: impl Fn() -> bool) {
    let held = async {
        while !holds() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    timeout(LONG, held).await.expect(what);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lanes_whose_native_path_is_blocked_stand_by_over_yggdrasil_in_both_directions() {
    let (key_a, key_b) = (key_of(1), key_of(3));
    let (transit, port) = transit_listener(seed(2)).await;
    let of_a = Allowlist::new(&[key_b]).expect("A's allowlist builds");
    let of_b = Allowlist::new(&[key_a]).expect("B's allowlist builds");
    let mut a = standing(1, port, of_a).await;
    let mut b = standing(3, port, of_b).await;
    a.gate.block();
    b.gate.block();
    let stack_a = a.role.attached_stack().expect("A's attach stack");
    let stack_b = b.role.attached_stack().expect("B's attach stack");
    let mut to_b = started(stack_a, key_a, key_b, vec![b.gate.address]).await;
    let mut to_a = started(stack_b, key_b, key_a, vec![a.gate.address]).await;
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let case = async {
            // Both dial at the same moment, over the same two payload endpoints.
            let paths = tokio::join!(echoed(&to_b, key_a), echoed(&to_a, key_b));
            assert_eq!(
                paths,
                (StreamPath::YggdrasilStandby, StreamPath::YggdrasilStandby)
            );
            stopped(&mut to_b).await;
            stopped(&mut to_a).await;
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    assert_eq!(a.hits.load(Ordering::SeqCst), 1, "A served B once");
    assert_eq!(b.hits.load(Ordering::SeqCst), 1, "B served A once");
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_returned_native_path_takes_new_streams_and_the_standby_leaves_with_its_last_one() {
    let (key_a, key_b) = (key_of(5), key_of(7));
    let (transit, port) = transit_listener(seed(6)).await;
    let of_a = Allowlist::new(&[key_b]).expect("A's allowlist builds");
    let of_b = Allowlist::new(&[key_a]).expect("B's allowlist builds");
    let mut a = standing(5, port, of_a).await;
    let mut b = standing(7, port, of_b).await;
    b.gate.block();
    let stack_a = a.role.attached_stack().expect("A's attach stack");
    let mut to_b = started(stack_a, key_a, key_b, vec![b.gate.address]).await;
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let case = async {
            let opened = timeout(OPEN_BOUND, to_b.open())
                .await
                .expect("the open answers within the bound")
                .expect("the lane stands by");
            assert_eq!(opened.path(), StreamPath::YggdrasilStandby);
            let mut held = opened.into_stream();
            held.write_all(b"held ").await.expect("request write");
            b.gate.unblock();
            let returned = async {
                while echoed(&to_b, key_a).await != StreamPath::Native {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            };
            timeout(WAIT, returned)
                .await
                .expect("a later open reports Native");
            assert_eq!(
                a.slots.available_permits(),
                LIMIT - 2,
                "the standby stays for its open stream"
            );
            held.write_all(b"stream").await.expect("request write");
            replied(held, key_a, "held stream").await;
            until("the standby is let go", || {
                a.slots.available_permits() == LIMIT - 1
            })
            .await;
            assert_eq!(echoed(&to_b, key_a).await, StreamPath::Native);
            assert_eq!(a.slots.available_permits(), LIMIT - 1, "one slot");
            stopped(&mut to_b).await;
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_key_gets_nothing_over_yggdrasil_until_it_is_allowed_again() {
    let (key_a, key_b) = (key_of(9), key_of(11));
    let (transit, port) = transit_listener(seed(10)).await;
    let of_a = Allowlist::new(&[key_b]).expect("A's allowlist builds");
    let of_b = Allowlist::new(&[key_a]).expect("B's allowlist builds");
    let table = of_a.clone();
    let mut a = standing(9, port, of_a).await;
    let mut b = standing(11, port, of_b).await;
    b.gate.block();
    let stack_a = a.role.attached_stack().expect("A's attach stack");
    let dial = stack_a.standby.clone().expect("a payload endpoint");
    let bound = || dial.is_bound(key_b.to_iroh());
    let mut to_b = started(stack_a, key_a, key_b, vec![b.gate.address]).await;
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let case = async {
            assert_eq!(echoed(&to_b, key_a).await, StreamPath::YggdrasilStandby);
            table.remove(key_b, true).expect("B is removed");
            until("the binding goes", || !bound()).await;
            let refused = timeout(OPEN_BOUND, to_b.open())
                .await
                .expect("the open answers within the bound")
                .expect_err("nothing reaches B");
            assert!(unreachable_failure(&refused), "{refused:?}");
            table.allow(key_b).expect("B is allowed again");
            until("the binding comes back", bound).await;
            assert_eq!(echoed(&to_b, key_a).await, StreamPath::YggdrasilStandby);
            stopped(&mut to_b).await;
            assert_eq!(a.slots.available_permits(), LIMIT, "no slot is left");
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    assert_eq!(b.hits.load(Ordering::SeqCst), 2, "B served A twice");
    drop(dial);
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dialed_key_without_a_place_is_bound_only_while_its_lane_lives() {
    let (key_a, key_b) = (key_of(13), key_of(15));
    let (transit, port) = transit_listener(seed(14)).await;
    // Sixteen named keys that run nowhere hold every place of A.
    let named: Vec<PeerKey> = (100..116).map(key_of).collect();
    let mut listed = named.clone();
    listed.push(key_b);
    let of_a = Allowlist::new(&listed).expect("A's allowlist builds");
    of_a.prioritize(&named);
    let of_b = Allowlist::new(&[key_a]).expect("B's allowlist builds");
    let mut a = standing(13, port, of_a).await;
    let mut b = standing(15, port, of_b).await;
    b.gate.block();
    let stack_a = a.role.attached_stack().expect("A's attach stack");
    let dial = stack_a.standby.clone().expect("a payload endpoint");
    let bound = || dial.is_bound(key_b.to_iroh());
    assert!(!bound(), "B holds no place");
    let to_b = started(stack_a, key_a, key_b, vec![b.gate.address]).await;
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let case = async {
            until("the claimed key is bound", bound).await;
            assert_eq!(echoed(&to_b, key_a).await, StreamPath::YggdrasilStandby);
            // The drop alone ends the lane.
            drop(to_b);
            until("the binding is released", || !bound()).await;
            until("the slot is released", || {
                a.slots.available_permits() == LIMIT
            })
            .await;
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    drop(dial);
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}

/// A dial of the payload handle that is expected to reach its peer.
pub(super) async fn connected(dial: &YggDial, peer: PeerKey) -> Session {
    timeout(WAIT, dial.connect(peer.to_iroh()))
        .await
        .expect("the standby dial answers within the bound")
        .expect("the standby dial connects")
}

/// One stream over `session` with its exact exchange.
pub(super) async fn served(session: &Session, own: PeerKey) {
    let mut stream = timeout(WAIT, session.open_stream())
        .await
        .expect("the stream opens in time")
        .expect("the stream opens");
    stream.write_all(b"kept").await.expect("request write");
    replied(stream, own, "kept").await;
}

/// A new dial that reaches `peer` and is denied there.
async fn denied(dial: &YggDial, peer: PeerKey) {
    let dialed = timeout(WAIT, dial.connect(peer.to_iroh()))
        .await
        .expect("the denial answers within the bound");
    let error = match dialed {
        Ok(session) => timeout(LONG, session.closed())
            .await
            .expect("the denial closes the session"),
        Err(error) => error,
    };
    assert_eq!(error, NetworkError::AccessDenied);
}

/// A new dial that nothing answers: the peer has no binding for the dialer.
async fn unanswered(dial: &YggDial, peer: PeerKey) {
    let dialed = timeout(WAIT, dial.connect(peer.to_iroh()))
        .await
        .expect("the dial ends within its own bound");
    assert!(dialed.is_err(), "nothing reaches the peer: {dialed:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_or_refused_key_keeps_its_live_session_and_gets_nothing_new() {
    let (key_a, key_b) = (key_of(17), key_of(19));
    let (transit, port) = transit_listener(seed(18)).await;
    let of_a = Allowlist::new(&[key_b]).expect("A's allowlist builds");
    let of_b = Allowlist::new(&[key_a]).expect("B's allowlist builds");
    let table = of_b.clone();
    let mut a = standing(17, port, of_a).await;
    let mut b = standing(19, port, of_b).await;
    let dial_a = a.role.attached_stack().expect("A's stack").standby;
    let dial_a = dial_a.expect("A's payload endpoint");
    let dial_b = b.role.attached_stack().expect("B's stack").standby;
    let dial_b = dial_b.expect("B's payload endpoint");
    let bound = || dial_b.is_bound(key_a.to_iroh());
    let claim = dial_a.claim(key_b.to_iroh());
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let case = async {
            let session = connected(&dial_a, key_b).await;
            served(&session, key_a).await;
            // Refused: what runs goes on over its binding, a new session is denied.
            table
                .set_access(key_a, KeyAccess::Refused)
                .expect("A is refused");
            served(&session, key_a).await;
            denied(&dial_a, key_b).await;
            assert!(bound(), "the live session keeps the binding");
            table
                .set_access(key_a, KeyAccess::Active)
                .expect("A is admitted again");
            // Removed, its sessions kept: the same.
            table.remove(key_a, false).expect("A is removed");
            served(&session, key_a).await;
            denied(&dial_a, key_b).await;
            assert!(bound(), "the live session keeps the binding");
            // Its last session ends, and the binding with it.
            drop(session);
            until("the binding goes with the last session", || !bound()).await;
            unanswered(&dial_a, key_b).await;
            // Refused without a session: nothing is answered either.
            table.allow(key_a).expect("A is allowed again");
            until("the binding comes back", bound).await;
            table
                .set_access(key_a, KeyAccess::Refused)
                .expect("A is refused");
            until("the binding goes", || !bound()).await;
            unanswered(&dial_a, key_b).await;
            table
                .set_access(key_a, KeyAccess::Active)
                .expect("A is admitted again");
            until("the binding comes back", bound).await;
            served(&connected(&dial_a, key_b).await, key_a).await;
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    drop((claim, dial_a, dial_b));
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_with_its_sessions_is_read_as_denied_and_closes_dialed_sessions_too() {
    let (key_a, key_b) = (key_of(21), key_of(23));
    let (transit, port) = transit_listener(seed(22)).await;
    let of_a = Allowlist::new(&[key_b]).expect("A's allowlist builds");
    let of_b = Allowlist::new(&[key_a]).expect("B's allowlist builds");
    let (table_a, table_b) = (of_a.clone(), of_b.clone());
    let mut a = standing(21, port, of_a).await;
    let mut b = standing(23, port, of_b).await;
    let dial_a = a.role.attached_stack().expect("A's stack").standby;
    let dial_a = dial_a.expect("A's payload endpoint");
    let dial_b = b.role.attached_stack().expect("B's stack").standby;
    let dial_b = dial_b.expect("B's payload endpoint");
    let claim = dial_a.claim(key_b.to_iroh());
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let case = async {
            let session = connected(&dial_a, key_b).await;
            served(&session, key_a).await;
            // B removes A: the close reaches A before B lets the binding go.
            table_b.remove(key_a, true).expect("A is removed");
            let error = timeout(LONG, session.closed())
                .await
                .expect("the close arrives");
            assert_eq!(error, NetworkError::AccessDenied);
            until("B's binding goes", || !dial_b.is_bound(key_a.to_iroh())).await;
            // A removes B: the session that A dialed goes with it.
            table_b.allow(key_a).expect("A is allowed again");
            until("B binds A", || dial_b.is_bound(key_a.to_iroh())).await;
            let session = connected(&dial_a, key_b).await;
            served(&session, key_a).await;
            table_a.remove(key_b, true).expect("B is removed");
            timeout(LONG, session.closed())
                .await
                .expect("the dialed session is closed");
            drop(session);
            until("A's binding goes", || !dial_a.is_bound(key_b.to_iroh())).await;
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    drop((claim, dial_a, dial_b));
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_place_holder_is_displaced_by_a_claim_and_a_live_one_is_not() {
    let (key_a, key_b, key_c) = (key_of(25), key_of(27), key_of(29));
    let (transit, port) = transit_listener(seed(26)).await;
    // Fifteen keys that run nowhere, then C, hold the sixteen places of A.
    let mut named: Vec<PeerKey> = (100..115).map(key_of).collect();
    named.push(key_c);
    let mut listed = named.clone();
    listed.push(key_b);
    let of_a = Allowlist::new(&listed).expect("A's allowlist builds");
    of_a.prioritize(&named);
    let of_c = Allowlist::new(&[key_a]).expect("C's allowlist builds");
    let mut a = standing(25, port, of_a).await;
    let mut c = standing(29, port, of_c).await;
    let stack_a = a.role.attached_stack().expect("A's attach stack");
    let dial_a = stack_a.standby.clone().expect("A's payload endpoint");
    let dial_c = c.role.attached_stack().expect("C's stack").standby;
    let dial_c = dial_c.expect("C's payload endpoint");
    let bound_c = || dial_a.is_bound(key_c.to_iroh());
    let bound_b = || dial_a.is_bound(key_b.to_iroh());
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("the silent candidate binds");
    let silent_address = silent.local_addr().expect("the silent candidate address");
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_c = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_c = std::pin::pin!(c.role.run(&mut shutdown_c));
        let case = async {
            until("A binds C", bound_c).await;
            let session = connected(&dial_c, key_a).await;
            served(&session, key_c).await;
            let mut to_b = started(stack_a, key_a, key_b, vec![silent_address]).await;
            until("the claimed key is bound", bound_b).await;
            assert!(bound_c(), "a place holder with a session keeps its binding");
            served(&session, key_c).await;
            // Idle now, C is the last place holder and gives way.
            drop(session);
            until("the idle place holder is displaced", || !bound_c()).await;
            unanswered(&dial_c, key_a).await;
            stopped(&mut to_b).await;
            until("the place holder is bound again", bound_c).await;
            served(&connected(&dial_c, key_a).await, key_c).await;
        };
        driving(run_a.as_mut(), driving(run_c.as_mut(), case)).await;
    }
    drop((dial_a, dial_c));
    closed(a).await;
    closed(c).await;
    transit_closed(transit).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lane_dropped_while_its_standby_dials_leaves_no_slot() {
    let (key_a, key_b) = (key_of(31), key_of(33));
    let (transit, port) = transit_listener(seed(32)).await;
    let of_a = Allowlist::new(&[key_b]).expect("A's allowlist builds");
    // B does not know A: nothing of A is answered, natively or over Yggdrasil.
    let of_b = Allowlist::new(&[key_of(35)]).expect("B's allowlist builds");
    let mut a = standing(31, port, of_a).await;
    let mut b = standing(33, port, of_b).await;
    b.gate.block();
    let stack_a = a.role.attached_stack().expect("A's attach stack");
    let to_b = started(stack_a, key_a, key_b, vec![b.gate.address]).await;
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let case = async {
            {
                let mut open = std::pin::pin!(to_b.open());
                // One native dial runs at a time, so two slots taken mean a standby dial too.
                let in_flight = until("a standby dial is in flight", || {
                    a.slots.available_permits() <= LIMIT - 2
                });
                tokio::select! {
                    _ = &mut open => panic!("nothing answers this lane"),
                    () = in_flight => {}
                }
            }
            drop(to_b);
            until("every slot is released", || {
                a.slots.available_permits() == LIMIT
            })
            .await;
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}

/// Like [`replying_handler`], and tells what arrived: `None` for a stream that was cut.
fn telling_handler(arrived: mpsc::UnboundedSender<Option<Vec<u8>>>) -> StreamHandler {
    Arc::new(move |peer: PeerKey, mut stream| {
        let arrived = arrived.clone();
        Box::pin(async move {
            let mut request = Vec::new();
            let whole = stream.read_to_end(&mut request).await.is_ok();
            let mut reply = format!("{peer}|").into_bytes();
            reply.extend_from_slice(&request);
            let _ = arrived.send(whole.then_some(request));
            let _ = stream.write_all(&reply).await;
            let _ = stream.shutdown().await;
        }) as Pin<Box<dyn Future<Output = ()> + Send>>
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finished_stream_dropped_on_a_replaced_standby_still_arrives_whole() {
    let (key_a, key_b) = (key_of(37), key_of(39));
    let (transit, port) = transit_listener(seed(38)).await;
    let of_a = Allowlist::new(&[key_b]).expect("A's allowlist builds");
    let of_b = Allowlist::new(&[key_a]).expect("B's allowlist builds");
    let (arrived, mut arrivals) = mpsc::unbounded_channel();
    let mut a = standing(37, port, of_a).await;
    let handler = telling_handler(arrived);
    let mut b = standing_with(39, port, of_b, handler, Arc::default()).await;
    b.gate.block();
    let stack_a = a.role.attached_stack().expect("A's attach stack");
    let mut to_b = started(stack_a, key_a, key_b, vec![b.gate.address]).await;
    {
        let mut shutdown_a = std::pin::pin!(std::future::pending::<()>());
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_a = std::pin::pin!(a.role.run(&mut shutdown_a));
        let mut run_b = std::pin::pin!(b.role.run(&mut shutdown_b));
        let case = async {
            let opened = timeout(OPEN_BOUND, to_b.open())
                .await
                .expect("the open answers within the bound")
                .expect("the lane stands by");
            assert_eq!(opened.path(), StreamPath::YggdrasilStandby);
            let mut held = opened.into_stream();
            b.gate.unblock();
            let returned = async {
                while echoed(&to_b, key_a).await != StreamPath::Native {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            };
            timeout(WAIT, returned)
                .await
                .expect("a later open reports Native");
            // More than a stream window, finished, and dropped without a read.
            let payload = vec![7_u8; 512 * 1024];
            let written = async {
                held.write_all(&payload).await.expect("request write");
                held.shutdown().await.expect("request finish");
                drop(held);
            };
            timeout(LONG, written)
                .await
                .expect("the payload is written");
            let whole = async {
                loop {
                    let request = arrivals.recv().await.expect("the handler tells");
                    let request = request.expect("no stream is cut");
                    if request.len() > 16 {
                        break request;
                    }
                }
            };
            let request = timeout(LONG, whole).await.expect("the payload arrives");
            assert!(request == payload, "an exact payload");
            until("the standby is let go", || {
                a.slots.available_permits() == LIMIT - 1
            })
            .await;
            stopped(&mut to_b).await;
        };
        driving(run_a.as_mut(), driving(run_b.as_mut(), case)).await;
    }
    closed(a).await;
    closed(b).await;
    transit_closed(transit).await;
}
