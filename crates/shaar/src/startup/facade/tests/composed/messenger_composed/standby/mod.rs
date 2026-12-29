//! A first dial by key without a record: a Peer in `standby` builds the lane all the same and
//! reaches the destination over Yggdrasil, and takes the native path once a later lookup of
//! the lane finds the record. Without a standby the lookup's answer stays. The path watch of
//! a key-only lane tells of that return without an open.

mod actions;
mod economy;
mod first_meeting;

use std::net::SocketAddr;
use std::time::Duration;

use shaar_ygg::YggTransport;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::super::messenger::{
    Probe, WAIT, assert_reply, composed_peer_server, composed_server_in, key, stop, target,
    transit_seed,
};
use super::key_only::{bootstrap_loopback, connect_by_key, exchange, loopback_of};
use super::{empty_server, start_recording};
use crate::config::Fallback;
use crate::native_discovery::runtime::owner::LoopbackPeer;
use crate::startup::facade::{Peer, PeerError, PeerKey, PeerTarget, SdkError, Server, StreamPath};
use crate::startup::resources::hidden_home;
use crate::startup::role::server_close::set_punch_candidates_for_tests;

pub(super) async fn started(server: Server) -> Peer {
    timeout(WAIT, Peer::start(server))
        .await
        .expect("the composed Peer starts in time")
        .expect("the composed Peer starts")
}

/// Makes the punch answers of `peer` carry an address that answers nothing, so that no dialer
/// reaches it natively without its record. The socket is kept by the caller.
pub(super) fn silent_punch(peer: &Peer) -> std::net::UdpSocket {
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("the silent candidate binds");
    let address: SocketAddr = silent.local_addr().expect("the silent candidate address");
    let port = peer.local_addr().expect("a bound address").port();
    set_punch_candidates_for_tests(port, vec![address]);
    silent
}

/// Two composed `standby` Peers where A has no record of B and B's punch answers reach
/// nothing: only Yggdrasil leads from A to B until the bootstrap serves `record`.
struct Unrecorded {
    bootstrap: LoopbackPeer,
    record: n0_mainline::MutableItem,
    transit: YggTransport,
    a: Peer,
    b: Peer,
    /// One signal per stream that B's handler took.
    served: mpsc::UnboundedReceiver<PeerKey>,
    _silent: std::net::UdpSocket,
}

async fn unrecorded(tag_a: u8, tag_b: u8, seed: u8) -> Unrecorded {
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) =
        super::super::local_transit_listener_seed(transit_seed(seed)).await;
    let (b_probe, served) = Probe::new(None);
    let b_server = composed_server_in(
        Fallback::Standby,
        tag_b,
        vec![key(tag_a)],
        b_probe,
        bootstrap_address,
        transit_port,
    );
    let (b, record, _) = start_recording(b_server, &mut bootstrap).await;
    let silent = silent_punch(&b);
    let (a_probe, _a_signal) = Probe::new(None);
    hidden_home::hide(key(tag_a));
    let a_server = composed_server_in(
        Fallback::Standby,
        tag_a,
        vec![key(tag_b)],
        a_probe,
        bootstrap_address,
        transit_port,
    );
    let a = started(a_server).await;
    // The Yggdrasil routes between the two nodes are up before a dial is timed.
    let composition = a.composition().expect("a composed Peer");
    let reached = composition.ygg_bridge_probe_for_tests(*key(tag_b).as_bytes(), WAIT);
    timeout(WAIT, reached)
        .await
        .expect("the probe ends in time")
        .expect("B answers over Yggdrasil");
    drop(composition);
    Unrecorded {
        bootstrap,
        record,
        transit,
        a,
        b,
        served,
        _silent: silent,
    }
}

impl Unrecorded {
    async fn closed(mut self) {
        stop(&mut self.a).await;
        stop(&mut self.b).await;
        timeout(WAIT, self.transit.close())
            .await
            .expect("the transit closes in time")
            .expect("the transit closes");
        drop(self.bootstrap);
    }
}

#[tokio::test]
async fn a_first_dial_with_an_unreachable_dht_stands_by_and_later_goes_native() {
    const A: u8 = 210;
    const B: u8 = 211;
    let mut pair = unrecorded(A, B, 60).await;

    // Nothing answers the lookup: the standby does not wait for it, so the first dial is
    // inside the failover criterion of 10 s.
    let dialed = pair.a.connect(PeerTarget::by_key(key(B)));
    let opened = timeout(Duration::from_secs(10), dialed)
        .await
        .expect("the standby serves inside the criterion")
        .expect("the first dial reaches B without a record");
    assert_eq!(opened.path(), StreamPath::YggdrasilStandby);
    let payload: &[u8] = b"no record yet";
    assert_reply(&exchange(opened, payload).await, key(A), payload);
    // B's handler signals each stream into a bounded channel before it reads: every exchange
    // takes its signal, or a later handler waits for room and never answers.
    assert_eq!(pair.served.try_recv().ok(), Some(key(A)), "B served it");

    // The DHT answers again: a later lookup of the lane finds the record.
    let native = async {
        loop {
            let opened = pair
                .a
                .connect(PeerTarget::by_key(key(B)))
                .await
                .expect("the lane serves");
            let path = opened.path();
            assert_reply(&exchange(opened, payload).await, key(A), payload);
            assert_eq!(pair.served.try_recv().ok(), Some(key(A)), "B served it");
            if path == StreamPath::Native {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    timeout(WAIT * 4, async {
        tokio::select! {
            () = native => {}
            _ = pair.bootstrap.serve_record(&pair.record) => unreachable!("serves until native"),
        }
    })
    .await
    .expect("a later open reports Native");
    assert_eq!(pair.a.lane_builds(key(B)), 1, "one lane all along");
    pair.closed().await;
}

/// Turns red if the return to the direct path is told only to a later open, or if it costs
/// the stream held on the standby.
#[tokio::test]
async fn a_lane_on_standby_reports_native_once_the_direct_path_returns_without_a_new_open() {
    const A: u8 = 223;
    const B: u8 = 224;
    let mut pair = unrecorded(A, B, 64).await;
    let dialed = pair.a.connect(PeerTarget::by_key(key(B)));
    let mut held = timeout(Duration::from_secs(10), dialed)
        .await
        .expect("the standby serves inside the criterion")
        .expect("the first dial reaches B without a record");
    assert_eq!(held.path(), StreamPath::YggdrasilStandby);
    let mut paths = pair.a.watch_path(key(B)).expect("a key-only lane");
    let standby = Some(StreamPath::YggdrasilStandby);
    assert_eq!(*paths.borrow_and_update(), standby);
    let connection = pair.a.watch_connection(key(B));
    let initial = connection.snapshot();
    assert!(initial.is_open(), "initial outbound snapshot: {initial:?}");
    assert_eq!(
        initial.path, standby,
        "initial outbound snapshot: {initial:?}"
    );
    assert!(
        initial.usable_paths.contains(&StreamPath::YggdrasilStandby),
        "initial outbound snapshot: {initial:?}"
    );
    assert!(
        initial.rtt.is_some(),
        "initial outbound snapshot: {initial:?}"
    );
    let inbound = pair.b.connection_snapshot(key(A));
    assert!(inbound.is_open(), "initial inbound snapshot: {inbound:?}");
    assert_eq!(
        inbound.path,
        Some(StreamPath::YggdrasilStandby),
        "initial inbound snapshot: {inbound:?}"
    );
    assert!(
        inbound.usable_paths.contains(&StreamPath::YggdrasilStandby),
        "initial inbound snapshot: {inbound:?}"
    );
    assert!(
        inbound.rtt.is_some(),
        "initial inbound snapshot: {inbound:?}"
    );
    let written = held.stream_mut().write_all(b"held ");
    timeout(WAIT, written)
        .await
        .expect("the write ends in time")
        .expect("the request write");

    // The DHT answers again; no open asks the lane for anything meanwhile.
    let returned = paths.wait_for(|path| *path == Some(StreamPath::Native));
    timeout(WAIT * 4, async {
        tokio::select! {
            told = returned => drop(told.expect("the lane lives")),
            _ = pair.bootstrap.serve_record(&pair.record) => unreachable!("serves until native"),
        }
    })
    .await
    .expect("the watch reports Native");
    let native = connection.snapshot();
    assert!(native.is_open(), "native outbound snapshot: {native:?}");
    assert_eq!(
        native.path,
        Some(StreamPath::Native),
        "native outbound snapshot: {native:?}"
    );
    assert!(
        native.usable_paths.contains(&StreamPath::Native),
        "native outbound snapshot: {native:?}"
    );
    assert!(native.rtt.is_some(), "native outbound snapshot: {native:?}");

    let reply = exchange(held, b"stream").await;
    assert_reply(&reply, key(A), b"held stream");
    let next = timeout(WAIT, pair.a.connect(PeerTarget::by_key(key(B))))
        .await
        .expect("the next open resolves in time")
        .expect("the lane serves");
    assert_eq!(next.path(), StreamPath::Native);
    assert_reply(&exchange(next, b"next").await, key(A), b"next");
    assert_eq!(pair.a.lane_builds(key(B)), 1, "one lane all along");
    pair.closed().await;
}

#[tokio::test]
async fn the_path_watch_is_absent_without_a_lane_and_closes_on_forget() {
    const A: u8 = 225;
    const B: u8 = 226;
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(65)).await;
    let (b_probe, _b_signal) = Probe::new(None);
    let b_server = composed_peer_server(B, vec![key(A)], b_probe, bootstrap_address, transit_port);
    let (mut peer_b, item_b, _) = start_recording(b_server, &mut bootstrap).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let a_server = composed_peer_server(A, vec![key(B)], a_probe, bootstrap_address, transit_port);
    let mut peer_a = started(a_server).await;
    assert!(peer_a.watch_path(key(B)).is_none(), "no lane yet");

    // A Direct lane has no path watch.
    let direct = timeout(WAIT, peer_a.connect(target(&peer_b)))
        .await
        .expect("the Direct open resolves in time")
        .expect("A dials B directly");
    assert_reply(&exchange(direct, b"direct").await, key(A), b"direct");
    assert!(peer_a.watch_path(key(B)).is_none(), "a Direct lane");
    assert!(matches!(peer_a.forget(key(B)).await, Ok(true)));

    let opened = connect_by_key(&peer_a, key(B), &mut bootstrap, &item_b)
        .await
        .expect("A dials B by key");
    assert_reply(&exchange(opened, b"first").await, key(A), b"first");
    let paths = peer_a.watch_path(key(B)).expect("a key-only lane");
    assert_eq!(*paths.borrow(), Some(StreamPath::Native));
    let unseen = paths.has_changed().expect("the lane lives");
    assert!(!unseen, "the present value counts as seen");
    assert!(matches!(peer_a.forget(key(B)).await, Ok(true)));
    actions::closed_on_none(paths).await;
    assert!(peer_a.watch_path(key(B)).is_none(), "forgotten");

    // A stop of the Server, here through its control, closes the watch of a new lane too.
    let opened = connect_by_key(&peer_a, key(B), &mut bootstrap, &item_b)
        .await
        .expect("A dials B by key again");
    assert_reply(&exchange(opened, b"again").await, key(A), b"again");
    let paths = peer_a.watch_path(key(B)).expect("a key-only lane");
    peer_a.server_control().request_stop();
    actions::closed_on_none(paths).await;
    assert!(peer_a.watch_path(key(B)).is_none(), "stopped");

    stop(&mut peer_a).await;
    stop(&mut peer_b).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn a_key_without_a_record_stays_not_found_unless_the_lane_can_stand_by() {
    const A: u8 = 212;
    const B: u8 = 213;
    const PLAIN: u8 = 214;
    const UNKNOWN: u8 = 215;
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(61)).await;
    let (b_probe, _b_signal) = Probe::new(None);
    let b_server = composed_server_in(
        Fallback::Standby,
        B,
        vec![key(A)],
        b_probe,
        bootstrap_address,
        transit_port,
    );
    let mut peer_b = started(b_server).await;
    let _silent = silent_punch(&peer_b);
    let (a_probe, _a_signal) = Probe::new(None);
    hidden_home::hide(key(A));
    let a_server = composed_server_in(
        Fallback::Standby,
        A,
        vec![key(B)],
        a_probe,
        bootstrap_address,
        transit_port,
    );
    let mut peer_a = started(a_server).await;
    let (plain_probe, _plain_signal) = Probe::new(None);
    let plain_server = composed_peer_server(
        PLAIN,
        vec![key(B)],
        plain_probe,
        bootstrap_address,
        transit_port,
    );
    let mut plain = started(plain_server).await;

    let served = std::cell::Cell::new(0_u32);
    let asked = key(B);
    let case = async {
        // In standby, to a key that the dialer does not allow: no standby, the answer stays.
        let unknown = peer_a.connect(PeerTarget::by_key(key(UNKNOWN))).await;
        assert!(
            matches!(unknown, Err(SdkError::Peer(PeerError::NotFound))),
            "{unknown:?}"
        );
        // In signal: no standby either.
        let without = plain.connect(PeerTarget::by_key(key(B))).await;
        assert!(
            matches!(without, Err(SdkError::Peer(PeerError::NotFound))),
            "{without:?}"
        );
        // The DHT holds no record of B: the dial stands by, as the ordinary Client does.
        let opened = peer_a
            .connect(PeerTarget::by_key(key(B)))
            .await
            .expect("the dial reaches B without a record");
        assert_eq!(opened.path(), StreamPath::YggdrasilStandby);
        let payload: &[u8] = b"absent record";
        assert_reply(&exchange(opened, payload).await, key(A), payload);
    };
    timeout(WAIT * 4, async {
        tokio::select! {
            () = case => {}
            _ = empty_server(&mut bootstrap, asked.as_bytes(), &served) => {
                unreachable!("the empty responder serves until the case ends")
            }
        }
    })
    .await
    .expect("the dials resolve in time");
    assert_eq!(peer_a.destination_count(), 1, "only B holds a place");
    assert_eq!(plain.destination_count(), 0);

    stop(&mut peer_a).await;
    stop(&mut plain).await;
    stop(&mut peer_b).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn first_dials_that_find_nothing_free_their_place_and_are_not_sticky() {
    const A: u8 = 216;
    const B: u8 = 217;
    const ABSENT: u8 = 218;
    const OTHER: u8 = 219;
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(62)).await;
    let (b_probe, _b_signal) = Probe::new(None);
    // B does not admit A yet: nothing of A is answered.
    let b_server = composed_server_in(
        Fallback::Standby,
        B,
        vec![key(OTHER)],
        b_probe,
        bootstrap_address,
        transit_port,
    );
    let (mut peer_b, item_b, _) = start_recording(b_server, &mut bootstrap).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let a_server = composed_server_in(
        Fallback::Standby,
        A,
        vec![key(B), key(ABSENT)],
        a_probe,
        bootstrap_address,
        transit_port,
    );
    // One destination place: a failed dial that kept it would refuse the next.
    let mut peer_a = timeout(WAIT, Peer::start_with_limit(a_server, 1))
        .await
        .expect("the composed Peer A starts in time")
        .expect("the composed Peer A starts");

    let served = std::cell::Cell::new(0_u32);
    let asked = key(B);
    let case = async {
        for absent in [ABSENT, B] {
            let dialed = peer_a.connect(PeerTarget::by_key(key(absent))).await;
            assert!(
                matches!(dialed, Err(SdkError::Peer(PeerError::NotFound))),
                "{dialed:?}"
            );
            assert_eq!(peer_a.destination_count(), 0, "the place is free");
        }
    };
    // Each miss takes the whole dial bound of an open, 20 s.
    timeout(WAIT * 6, async {
        tokio::select! {
            () = case => {}
            _ = empty_server(&mut bootstrap, asked.as_bytes(), &served) => {
                unreachable!("the empty responder serves until the case ends")
            }
        }
    })
    .await
    .expect("the dials end in time");

    // The same key, now with B answering: the record is looked up again and B is reached.
    peer_b
        .server_control()
        .allow_key(key(A))
        .expect("B admits A");
    let opened = timeout(WAIT * 4, async {
        tokio::select! {
            opened = peer_a.connect(PeerTarget::by_key(key(B))) => opened,
            _ = bootstrap.serve_record(&item_b) => unreachable!("serves until resolved"),
        }
    })
    .await
    .expect("the dial resolves in time")
    .expect("the earlier miss did not stick");
    assert_eq!(opened.path(), StreamPath::Native);
    let payload: &[u8] = b"found later";
    assert_reply(&exchange(opened, payload).await, key(A), payload);
    assert_eq!(peer_a.destination_count(), 1);

    stop(&mut peer_a).await;
    stop(&mut peer_b).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn two_first_dials_that_are_both_given_up_leave_no_place_taken() {
    const A: u8 = 220;
    const ABSENT: u8 = 221;
    const NEXT: u8 = 222;
    let (bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(63)).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let a_server = composed_server_in(
        Fallback::Standby,
        A,
        vec![key(ABSENT)],
        a_probe,
        bootstrap_address,
        transit_port,
    );
    let mut peer_a = timeout(WAIT, Peer::start_with_limit(a_server, 1))
        .await
        .expect("the composed Peer A starts in time")
        .expect("the composed Peer A starts");

    // One open runs and one waits behind it; their caller gives both up.
    let given_up = timeout(Duration::from_secs(2), async {
        tokio::join!(
            peer_a.connect(PeerTarget::by_key(key(ABSENT))),
            peer_a.connect(PeerTarget::by_key(key(ABSENT))),
        )
    })
    .await;
    assert!(given_up.is_err(), "no open ends so soon: {given_up:?}");
    let freed = async {
        while peer_a.reserve_destination(key(NEXT)).is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    timeout(WAIT, freed).await.expect("the place is free again");

    stop(&mut peer_a).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

/// Turns red if the view of a Client stays on a path that is dead, or if the silence of a cut
/// path does not show before the route moves.
async fn client_returns_from_standby(manual: bool) {
    // The two cases run side by side, and one process holds a key once.
    let (host, guest) = if manual { (238, 239) } else { (236, 237) };
    let (bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (socket, address) = super::own_listener::socket().await;
    drop(socket);
    let (served_probe, _served) = Probe::new(None);
    let mut server = started(super::own_listener::server(
        host,
        vec![key(guest)],
        bootstrap_address.into(),
        address,
        vec![],
        served_probe,
        None,
    ))
    .await;
    let network = crate::startup::facade::NetworkSpec::new(
        vec![bootstrap_address.to_string()],
        vec![format!("tcp://{address}")],
    );
    let client =
        crate::startup::facade::Client::builder(super::super::messenger::marked(guest), key(host))
            .server_address(loopback_of(server.local_addr().expect("a bound address")))
            .network(crate::startup::facade::Network::Custom(network))
            .fallback(Fallback::Standby)
            .build()
            .expect("the Client builds");
    let mut client = tokio::time::timeout(WAIT, client.start())
        .await
        .expect("the Client starts in time")
        .expect("the Client starts");
    let view = client.watch_connection();
    let seen = std::cell::RefCell::new(Vec::new());
    let mut flake = crate::startup::facade::tests::Flake959Guard::new("direct_open", || {
        format!("seen={:?}", seen.borrow())
    });
    let direct = tokio::time::timeout(WAIT, client.connect_with_path())
        .await
        .expect("the direct open resolves")
        .expect("the direct open");
    assert_eq!(direct.path(), StreamPath::Native);
    assert_reply(&exchange(direct, b"before").await, key(guest), b"before");
    assert_eq!(view.snapshot().path, Some(StreamPath::Native));

    use crate::ConnectionActionError as Error;
    assert_eq!(
        timeout(WAIT, client.try_direct()).await.unwrap(),
        Err(Error::AlreadyDirect)
    );
    assert_eq!(
        client.prefer(StreamPath::GenericBackup).await,
        Err(Error::UnsupportedPath)
    );
    assert_eq!(client.close("bad\nreason").await, Err(Error::InvalidReason));
    let mut status = client.status();
    for (preference, expected) in [
        (
            Some(StreamPath::YggdrasilStandby),
            StreamPath::YggdrasilStandby,
        ),
        (None, StreamPath::Native),
    ] {
        timeout(WAIT, async {
            match preference {
                Some(path) => client.prefer(path).await.unwrap(),
                None => client.prefer_automatic().await.unwrap(),
            }
            let _ = status
                .wait_for(|state| {
                    *state
                        == crate::ClientStatus::Running {
                            path: Some(expected),
                        }
                })
                .await
                .unwrap();
            let opened = client.connect_with_path().await.unwrap();
            assert_eq!(opened.path(), expected);
            assert_eq!(view.snapshot().path, Some(expected));
            assert_reply(
                &exchange(opened, b"preferred").await,
                key(guest),
                b"preferred",
            );
        })
        .await
        .expect("the selected path serves a new stream");
    }

    let stack = server.stack.as_ref().expect("a composed Peer");
    let gate = stack.dial.native_packet_gate();
    gate.set_blocked(true);
    flake.mark("cut");
    let mut longest = std::time::Duration::ZERO;
    let moved = async {
        loop {
            let now = view.snapshot();
            match now.path {
                Some(StreamPath::Native) => longest = longest.max(now.silence.unwrap()),
                Some(StreamPath::YggdrasilStandby) => break,
                _ => {}
            }
            if seen.borrow().last() != Some(&(now.state, now.path)) {
                seen.borrow_mut().push((now.state, now.path));
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(WAIT, moved)
        .await
        .expect("the view moves to the standby");
    assert!(longest.as_secs() >= 2, "the silence showed: {longest:?}");
    if manual {
        timeout(WAIT, client.prefer(StreamPath::Native))
            .await
            .expect("the down-path preference ends in time")
            .expect("preferring a down direct path remains accepted");
    }
    flake.mark("standby_open");
    let standby = tokio::time::timeout(WAIT, client.connect_with_path())
        .await
        .expect("the standby open resolves")
        .expect("the standby open");
    assert_eq!(standby.path(), StreamPath::YggdrasilStandby);
    assert_reply(&exchange(standby, b"after").await, key(guest), b"after");

    // The bootstrap stays silent, so the configured address is the only return route in both cases.
    if manual {
        flake.mark("try_direct");
        actions::accepted_direct(|| client.try_direct()).await;
    }
    gate.set_blocked(false);
    flake.mark("preferred_recovery");
    timeout(WAIT * 4, async {
        while view.snapshot().path != Some(StreamPath::Native) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let recovered = client.connect_with_path().await.unwrap();
        assert_eq!(recovered.path(), StreamPath::Native);
        assert_reply(&exchange(recovered, b"back").await, key(guest), b"back");
    })
    .await
    .expect(if manual {
        "the preferred path returns after the request, without an open"
    } else {
        "the preferred path returns without an open or manual direct action"
    });

    flake.mark("reconnect");
    let closing = client.close("live test reconnect");
    timeout(WAIT, closing).await.unwrap().unwrap();
    let reopened = timeout(WAIT, client.connect_with_path())
        .await
        .unwrap()
        .unwrap();
    assert_reply(&exchange(reopened, b"again").await, key(guest), b"again");

    flake.mark("shutdown");
    client.request_stop();
    timeout(WAIT, client.wait()).await.unwrap().unwrap();
    timeout(WAIT, async {
        assert_eq!(client.close("late").await, Err(Error::Ended));
        assert_eq!(client.try_direct().await, Err(Error::Ended));
        assert_eq!(client.prefer_automatic().await, Err(Error::Ended));
        assert_eq!(client.prefer(StreamPath::Native).await, Err(Error::Ended));
    })
    .await
    .unwrap();
    assert_eq!(view.snapshot().state, crate::ConnectionState::Ended);
    drop(flake);
    stop(&mut server).await;
    drop(bootstrap);
}
