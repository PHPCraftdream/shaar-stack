//! A first dial by key without a record: a Peer in `standby` builds the lane all the same and
//! reaches the destination over Yggdrasil, and takes the native path once a later lookup of
//! the lane finds the record. Without a standby the lookup's answer stays.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::time::timeout;

use super::super::messenger::{
    Probe, WAIT, assert_reply, composed_peer_server, composed_server_in, key, stop, transit_seed,
};
use super::key_only::{bootstrap_loopback, exchange};
use super::{empty_server, start_recording};
use crate::config::Fallback;
use crate::startup::facade::{Peer, PeerError, PeerTarget, SdkError, Server, StreamPath};
use crate::startup::role::server_close::set_punch_candidates_for_tests;

async fn started(server: Server) -> Peer {
    timeout(WAIT, Peer::start(server))
        .await
        .expect("the composed Peer starts in time")
        .expect("the composed Peer starts")
}

/// Makes the punch answers of `peer` carry an address that answers nothing, so that no dialer
/// reaches it natively without its record. The socket is kept by the caller.
fn silent_punch(peer: &Peer) -> std::net::UdpSocket {
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("the silent candidate binds");
    let address: SocketAddr = silent.local_addr().expect("the silent candidate address");
    let port = peer.local_addr().expect("a bound address").port();
    set_punch_candidates_for_tests(port, vec![address]);
    silent
}

#[tokio::test]
async fn a_first_dial_with_an_unreachable_dht_stands_by_and_later_goes_native() {
    const A: u8 = 210;
    const B: u8 = 211;
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(60)).await;
    let (b_probe, mut b_signal) = Probe::new(None);
    let b_server = composed_server_in(
        Fallback::Standby,
        B,
        vec![key(A)],
        b_probe.clone(),
        bootstrap_address,
        transit_port,
    );
    let (mut peer_b, item_b, _) = start_recording(b_server, &mut bootstrap).await;
    let _silent = silent_punch(&peer_b);
    let (a_probe, _a_signal) = Probe::new(None);
    let a_server = composed_server_in(
        Fallback::Standby,
        A,
        vec![key(B)],
        a_probe,
        bootstrap_address,
        transit_port,
    );
    let mut peer_a = started(a_server).await;
    // The Yggdrasil routes between the two nodes are up before the dial is timed.
    let composition = peer_a.composition().expect("a composed Peer");
    let reached = composition.ygg_bridge_probe_for_tests(*key(B).as_bytes(), WAIT);
    timeout(WAIT, reached)
        .await
        .expect("the probe ends in time")
        .expect("B answers over Yggdrasil");
    drop(composition);

    // Nothing answers the lookup: the standby does not wait for it, so the first dial is
    // inside the failover criterion of 10 s.
    let dialed = peer_a.connect(PeerTarget::by_key(key(B)));
    let opened = timeout(Duration::from_secs(10), dialed)
        .await
        .expect("the standby serves inside the criterion")
        .expect("the first dial reaches B without a record");
    assert_eq!(opened.path(), StreamPath::YggdrasilStandby);
    let payload: &[u8] = b"no record yet";
    assert_reply(&exchange(opened, payload).await, key(A), payload);
    // B's handler signals each stream into a bounded channel before it reads: every exchange
    // takes its signal, or a later handler waits for room and never answers.
    assert_eq!(b_signal.try_recv().ok(), Some(key(A)), "B served it");

    // The DHT answers again: a later lookup of the lane finds the record.
    let native = async {
        loop {
            let opened = peer_a
                .connect(PeerTarget::by_key(key(B)))
                .await
                .expect("the lane serves");
            let path = opened.path();
            assert_reply(&exchange(opened, payload).await, key(A), payload);
            assert_eq!(b_signal.try_recv().ok(), Some(key(A)), "B served it");
            if path == StreamPath::Native {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    timeout(WAIT * 4, async {
        tokio::select! {
            () = native => {}
            _ = bootstrap.serve_record(&item_b) => unreachable!("serves until native"),
        }
    })
    .await
    .expect("a later open reports Native");
    assert_eq!(peer_a.lane_builds(key(B)), 1, "one lane all along");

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
