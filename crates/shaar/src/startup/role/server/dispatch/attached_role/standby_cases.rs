// Lanes stand by over Yggdrasil (PDN-3): composed Servers in `standby` on ONE loopback transit.
// A lane is given only a gate in front of its peer's native socket, which the case blocks and
// opens, and the punch of the peer answers a silent address, so nothing goes round the gate.
// Included into a module of `attached_role_cases.rs`, so no inner doc comment is allowed here.

use crate::network::{AdmissionSlots, NativeGate};
use crate::startup::role::server_close::set_punch_candidates_for_tests;

use super::lane_cases::{started, stopped};
use super::*;

/// The session limit of every Server here.
const LIMIT: usize = 8;

/// The seeds of this file alone: an Yggdrasil key is used once in the test process.
fn seed(tag: u8) -> [u8; 32] {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"pdn3");
    seed
}

fn key_of(tag: u8) -> PeerKey {
    PeerKey::of(&Identity::from_seed(seed(tag)))
}

/// One composed Server in `standby`, with the gate that stands for its native path.
struct Standing {
    role: ServerRole,
    config: ServerConfig,
    gate: NativeGate,
    hits: Arc<AtomicUsize>,
    slots: AdmissionSlots,
    _silent: std::net::UdpSocket,
    _bootstrap: std::net::UdpSocket,
}

async fn standing(tag: u8, transit_port: u16, allow: Allowlist) -> Standing {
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
    let hits = Arc::new(AtomicUsize::new(0));
    let mut role = ServerRole::new(
        config.clone(),
        &Identity::from_seed(seed(tag)),
        allow,
        Limits::new(LIMIT).expect("fixture limits"),
        RoleOptions::default(),
    )
    .expect("the composed server role builds")
    .with_handler(replying_handler(Arc::clone(&hits)));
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

async fn closed(mut server: Standing) {
    timeout(CLOSE_BUDGET, server.role.shutdown())
        .await
        .expect("the Server closes within the budget")
        .expect("the Server closes cleanly");
    assert_binds_released(&server.config);
    server.gate.stop().await;
}

async fn transit_closed(transit: YggTransport) {
    timeout(CLOSE_BUDGET, transit.close())
        .await
        .expect("the transit closes within the budget")
        .expect("the transit closes cleanly");
}

/// Reads the whole reply of a finished request and compares it exactly.
async fn replied(mut stream: ServiceStream, own: PeerKey, request: &str) {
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
async fn echoed(client: &AttachedClient, own: PeerKey) -> StreamPath {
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
async fn until(what: &str, holds: impl Fn() -> bool) {
    let held = async {
        while !holds() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    timeout(WAIT, held).await.expect(what);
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
            // An open that its caller drops while the lane dials.
            tokio::select! {
                biased;
                _ = to_b.open() => panic!("no route is there yet"),
                () = std::future::ready(()) => {}
            }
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
