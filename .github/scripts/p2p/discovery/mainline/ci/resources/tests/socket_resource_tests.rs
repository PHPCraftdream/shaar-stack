// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::Duration;

use super::KrpcSocket;
use crate::common::{
    ErrorSpecific, Id, Message, MessageType, RequestSpecific, RequestTypeSpecific,
};
use crate::resource::{OperationId, ResourceError};
use tokio::sync::oneshot;

#[path = "overlap_socket_tests.rs"]
mod overlap_socket;

fn capture() -> (UdpSocket, SocketAddrV4) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("loopback capture");
    let address = match socket.local_addr().expect("capture address") {
        std::net::SocketAddr::V4(address) => address,
        _ => unreachable!("IPv4 socket"),
    };
    socket.set_nonblocking(true).expect("nonblocking capture");
    (socket, address)
}

fn ping() -> RequestSpecific {
    RequestSpecific {
        requester_id: Id::from([1_u8; 20]),
        request_type: RequestTypeSpecific::Ping,
    }
}

fn owned_socket() -> KrpcSocket {
    let mut socket = KrpcSocket::client().expect("KRPC socket");
    socket.enable_owned_resources();
    socket
}

fn new_operation(socket: &mut KrpcSocket) -> OperationId {
    socket.allocate_operation().expect("operation")
}

#[test]
fn put_deadline_index_is_bounded_and_reusable_after_retirement() {
    let mut resources = super::resources::SocketResources::default();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let targets: Vec<_> = (0..8u8).map(|value| Id::from([value; 20])).collect();
    for target in targets.iter().copied() {
        resources.register_owned_put_deadline(target, deadline).unwrap();
    }
    let ninth = Id::from([8; 20]);
    assert_eq!(
        resources.register_owned_put_deadline(ninth, deadline),
        Err(ResourceError::OperationLimit),
    );
    assert_eq!(resources.owned_put_deadline(ninth), None);
    resources.retire_owned_put_deadline(targets[0]);
    resources.register_owned_put_deadline(ninth, deadline).unwrap();
    assert_eq!(resources.owned_put_deadline(ninth), Some(deadline));
}

#[tokio::test]
async fn past_deadline_request_is_rejected_without_resource_growth() {
    let (_, destination) = capture();
    let mut socket = owned_socket();
    let operation = new_operation(&mut socket);
    socket
        .register_owned_deadline(operation, tokio::time::Instant::now())
        .unwrap();
    assert_eq!(
        socket.request_owned(destination, ping(), operation),
        Err(ResourceError::DeadlineExceeded)
    );
    assert_eq!(socket.owned_test_state(), Some((0, 0, 0, 0)));
}

#[tokio::test(start_paused = true)]
async fn queued_packet_with_tightened_expired_deadline_is_not_transmitted() {
    let (peer, destination) = capture();
    let mut socket = owned_socket();
    let operation = new_operation(&mut socket);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    socket.register_owned_deadline(operation, deadline).unwrap();
    socket
        .request_owned(destination, ping(), operation)
        .unwrap();
    socket
        .register_owned_deadline(operation, deadline - Duration::from_secs(1))
        .unwrap();
    tokio::time::advance(Duration::from_secs(9)).await;
    socket.flush_owned().await;
    let state = socket.owned_test_state().unwrap();
    assert_eq!((state.0, state.2, state.3), (0, 0, 0));
    assert_eq!(
        peer.recv_from(&mut [0; 2048]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn expired_request_does_not_block_a_later_valid_packet() {
    let (peer, destination) = capture();
    let mut socket = owned_socket();
    let expired = new_operation(&mut socket);
    let valid = new_operation(&mut socket);
    let future = tokio::time::Instant::now() + Duration::from_secs(30);
    socket.register_owned_deadline(expired, future).unwrap();
    socket.register_owned_deadline(valid, future).unwrap();
    let expired_tid = socket.request_owned(destination, ping(), expired).unwrap();
    let valid_tid = socket.request_owned(destination, ping(), valid).unwrap();
    socket
        .register_owned_deadline(expired, tokio::time::Instant::now())
        .unwrap();
    socket.flush_owned().await;
    let mut bytes = [0; 2048];
    let (length, _) = peer.recv_from(&mut bytes).unwrap();
    assert_eq!(
        Message::from_bytes(&bytes[..length])
            .unwrap()
            .transaction_id,
        valid_tid
    );
    assert!(!socket.owned_inflight(expired_tid));
    assert!(socket.owned_inflight(valid_tid));
    assert_eq!(socket.owned_test_state(), Some((0, 0, 1, 1)));
    assert_eq!(socket.owned_failure(), None);
}

#[tokio::test]
async fn owned_deadline_registration_is_bounded_and_never_extended() {
    let mut socket = owned_socket();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let first = new_operation(&mut socket);
    socket.register_owned_deadline(first, deadline).unwrap();
    socket
        .register_owned_deadline(first, deadline + Duration::from_secs(10))
        .unwrap();
    assert_eq!(socket.owned_deadline(first), Some(deadline));
    let earlier = deadline - Duration::from_secs(1);
    socket.register_owned_deadline(first, earlier).unwrap();
    assert_eq!(socket.owned_deadline(first), Some(earlier));
    for _ in 0..7 {
        let operation = new_operation(&mut socket);
        socket.register_owned_deadline(operation, deadline).unwrap();
    }
    let ninth = new_operation(&mut socket);
    assert_eq!(
        socket.register_owned_deadline(ninth, deadline),
        Err(ResourceError::OperationLimit)
    );
}

#[tokio::test]
async fn operation_and_aggregate_caps_apply_to_actual_transactions() {
    let (_, destination) = capture();
    let mut socket = owned_socket();
    let first = new_operation(&mut socket);
    for _ in 0..16 {
        socket.request_owned(destination, ping(), first).unwrap();
    }
    assert_eq!(
        socket.request_owned(destination, ping(), first),
        Err(ResourceError::RpcLimit)
    );
    assert_eq!(socket.operation_rpc_len(first), 16);
    for _ in 1..8 {
        let operation = new_operation(&mut socket);
        for _ in 0..16 {
            socket
                .request_owned(destination, ping(), operation)
                .unwrap();
        }
    }
    let full_state = socket.owned_test_state().unwrap();
    assert_eq!((full_state.0, full_state.2, full_state.3), (128, 128, 128));
    let ninth = new_operation(&mut socket);
    assert_eq!(
        socket.request_owned(destination, ping(), ninth),
        Err(ResourceError::RpcLimit)
    );
    assert_eq!(socket.owned_test_state(), Some(full_state));
}

#[tokio::test]
async fn encode_and_enqueue_failures_rollback_all_real_reservations() {
    let (_, destination) = capture();
    let mut socket = owned_socket();
    let operation = new_operation(&mut socket);
    socket.fail_next_encode_for_test();
    assert_eq!(
        socket.request_owned(destination, ping(), operation),
        Err(ResourceError::Encode)
    );
    assert_eq!(socket.owned_test_state(), Some((0, 0, 0, 0)));
    socket.fail_next_enqueue_for_test();
    assert_eq!(
        socket.request_owned(destination, ping(), operation),
        Err(ResourceError::Enqueue)
    );
    assert_eq!(socket.owned_test_state(), Some((0, 0, 0, 0)));
    assert!(socket.request_owned(destination, ping(), operation).is_ok());
}

#[tokio::test]
async fn outbox_count_and_size_bounds_charge_real_queue() {
    let (peer, destination) = capture();
    let mut socket = owned_socket();
    socket
        .send_datagram_owned(vec![0; 2048], destination)
        .unwrap();
    assert_eq!(socket.owned_test_state(), Some((1, 2048, 0, 0)));
    socket.flush_owned().await;
    let mut received = [0; 2048];
    let (length, _) = peer.recv_from(&mut received).unwrap();
    assert_eq!(length, 2048);
    assert_eq!(socket.owned_test_state(), Some((0, 0, 0, 0)));

    let (peer, destination) = capture();
    let mut socket = owned_socket();
    for _ in 0..128 {
        socket
            .send_datagram_owned(vec![0; 2048], destination)
            .unwrap();
    }
    let state = socket.owned_test_state().unwrap();
    assert_eq!((state.0, state.2, state.3), (128, 0, 0));
    assert_eq!(state.1, 128 * 2048);
    assert_eq!(
        socket.send_datagram_owned(vec![0], destination),
        Err(ResourceError::OutboxFull)
    );
    assert_eq!(socket.owned_test_state(), Some(state));
    socket.flush_owned().await;
    let mut received = [0; 2048];
    let (length, _) = peer.recv_from(&mut received).unwrap();
    assert_eq!(length, 2048);
    assert_eq!(socket.owned_test_state(), Some((0, 0, 0, 0)));
    let mut other = owned_socket();
    assert_eq!(
        other.send_datagram_owned(vec![0; 2049], destination),
        Err(ResourceError::DatagramTooLarge)
    );
    assert_eq!(other.owned_test_state(), Some((0, 0, 0, 0)));
}

#[tokio::test]
async fn cancellation_at_real_send_gate_retains_rpc_and_datagram_charges() {
    let (_, destination) = capture();
    let mut socket = owned_socket();
    let operation = new_operation(&mut socket);
    let tid = socket
        .request_owned(destination, ping(), operation)
        .unwrap();
    for _ in 0..127 {
        socket
            .send_datagram_owned(vec![0; 2048], destination)
            .unwrap();
    }
    let (entered, entered_rx) = oneshot::channel();
    let (release, release_rx) = oneshot::channel();
    socket.hold_next_send_for_test(entered, release_rx);
    let mut flush = Box::pin(socket.flush_owned());
    tokio::select! { result = entered_rx => result.unwrap(), _ = &mut flush => panic!("send was not held") }
    drop(flush);
    let state = socket.owned_test_state().unwrap();
    assert_eq!((state.0, state.2, state.3), (128, 1, 1));
    assert!(state.1 > 127 * 2048);
    assert!(release.send(()).is_err());
    socket.expire_owned_requests(Duration::ZERO);
    assert_eq!(socket.owned_test_state(), Some(state));
    assert_eq!(
        socket.send_datagram_owned(vec![0], destination),
        Err(ResourceError::OutboxFull)
    );
    socket.flush_owned().await;
    let state = socket.owned_test_state().unwrap();
    assert_eq!((state.0, state.2, state.3), (0, 1, 1));
    assert_eq!(state.1, 0);
    assert!(socket.owned_inflight(tid));
    socket.cancel_owned_operation(operation);
    assert_eq!(socket.owned_test_state(), Some((0, 0, 0, 0)));
}

#[tokio::test]
async fn send_failure_and_timeout_release_actual_owned_transactions() {
    let (_, destination) = capture();
    let mut failed = owned_socket();
    let operation = new_operation(&mut failed);
    failed
        .request_owned(destination, ping(), operation)
        .unwrap();
    failed.fail_next_send_for_test();
    failed.flush_owned().await;
    assert_eq!(failed.owned_failure(), None);
    assert_eq!(
        failed.take_owned_operation_errors(),
        vec![(operation, ResourceError::Send)]
    );
    assert_eq!(failed.owned_test_state(), Some((0, 0, 0, 0)));
    let (peer, destination) = capture();
    let mut socket = owned_socket();
    let operation = new_operation(&mut socket);
    let tid = socket
        .request_owned(destination, ping(), operation)
        .unwrap();
    socket.flush_owned().await;
    let mut bytes = [0; 2048];
    let (length, _) = peer.recv_from(&mut bytes).unwrap();
    assert_eq!(
        Message::from_bytes(&bytes[..length])
            .unwrap()
            .transaction_id,
        tid
    );
    assert!(socket.owned_inflight(tid));
    assert_eq!(socket.owned_test_state(), Some((0, 0, 1, 1)));
    socket.expire_owned_requests(Duration::ZERO);
    assert_eq!(socket.owned_test_state(), Some((0, 0, 0, 0)));
    assert_eq!(socket.owned_failure(), None);
}

#[tokio::test]
async fn cancellation_releases_only_selected_operation() {
    let (_, destination) = capture();
    let mut socket = owned_socket();
    let first = new_operation(&mut socket);
    let second = new_operation(&mut socket);
    let first_tid = socket.request_owned(destination, ping(), first).unwrap();
    let second_tid = socket.request_owned(destination, ping(), second).unwrap();
    socket.cancel_owned_operation(first);
    assert!(!socket.owned_inflight(first_tid));
    assert!(socket.owned_inflight(second_tid));
    assert_eq!(socket.operation_rpc_len(first), 0);
    assert_eq!(socket.operation_rpc_len(second), 1);
    socket.cancel_owned_operation(second);
    assert_eq!(socket.owned_test_state(), Some((0, 0, 0, 0)));
}

#[tokio::test]
async fn actual_udp_wrong_source_cannot_complete_transaction() {
    let (peer, destination) = capture();
    let (wrong_peer, _) = capture();
    let mut socket = owned_socket();
    let operation = new_operation(&mut socket);
    let tid = socket
        .request_owned(destination, ping(), operation)
        .unwrap();
    socket.flush_owned().await;

    let mut bytes = [0; 2048];
    let (length, local) = peer.recv_from(&mut bytes).unwrap();
    let request = Message::from_bytes(&bytes[..length]).unwrap();
    assert_eq!(request.transaction_id, tid);
    let reply = Message {
        transaction_id: request.transaction_id,
        message_type: MessageType::Error(ErrorSpecific {
            code: 201,
            description: "fixture version".to_owned(),
        }),
        version: request.version,
        read_only: false,
        requester_ip: None,
    }
    .to_bytes()
    .unwrap();

    wrong_peer.send_to(&reply, local).unwrap();
    assert!(socket.recv_from().await.is_none());
    assert!(socket.owned_inflight(tid));
    assert_eq!(socket.owned_test_state().unwrap().2, 1);

    peer.send_to(&reply, local).unwrap();
    assert!(socket.recv_from().await.is_some());
    assert!(!socket.owned_inflight(tid));
    assert_eq!(socket.owned_test_state(), Some((0, 0, 0, 0)));
}

#[tokio::test]
async fn owned_transaction_id_space_exhausts_without_reusing_or_leaking_state() {
    let (_, destination) = capture();
    let mut socket = owned_socket();
    socket.inflight_requests.next_tid = u32::MAX - 1;
    let operation = new_operation(&mut socket);
    assert_eq!(
        socket
            .request_owned(destination, ping(), operation)
            .unwrap(),
        u32::MAX - 1
    );
    assert_eq!(
        socket
            .request_owned(destination, ping(), operation)
            .unwrap(),
        u32::MAX
    );
    let retained = socket.owned_test_state().unwrap();
    assert_eq!((retained.0, retained.2, retained.3), (2, 2, 2));
    assert!(retained.1 > 0);
    assert_eq!(socket.operation_rpc_len(operation), 2);
    assert_eq!(
        socket.request_owned(destination, ping(), operation),
        Err(ResourceError::TransactionSpaceExhausted)
    );
    assert_eq!(socket.owned_test_state(), Some(retained));
    socket.cancel_owned_operation(operation);
    assert_eq!(socket.owned_test_state(), Some((0, 0, 0, 0)));
}

#[tokio::test]
async fn unowned_legacy_socket_keeps_unbounded_request_path() {
    let (_, destination) = capture();
    let mut socket = KrpcSocket::client().unwrap();
    for _ in 0..129 {
        let tid = socket.request(destination, ping());
        assert!(socket.inflight(&tid));
        assert_eq!(socket.owned_test_state(), None);
    }
    assert!(!socket.is_owned_profile());
}

#[tokio::test(start_paused = true)]
async fn original_deadline_is_enforced_at_real_send_after_flush_cancellation() {
    for expired in [false, true] {
        let (peer, destination) = capture();
        let mut socket = owned_socket();
        let operation = new_operation(&mut socket);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        socket.register_owned_deadline(operation, deadline).unwrap();
        let tid = socket
            .request_owned(destination, ping(), operation)
            .unwrap();
        let (entered, entered_rx) = oneshot::channel();
        let (release, release_rx) = oneshot::channel();
        socket.hold_next_persistent_send_for_test(entered, release_rx);
        let mut flush = Box::pin(socket.flush_owned());
        tokio::select! { result = entered_rx => result.unwrap(), _ = &mut flush => panic!("persistent send was not held") }
        drop(flush);
        let state = socket.owned_test_state().unwrap();
        assert_eq!((state.0, state.2, state.3), (1, 1, 1));
        assert!(state.1 > 0);

        tokio::time::advance(if expired {
            Duration::from_secs(10)
        } else {
            Duration::from_millis(9_999)
        })
        .await;
        assert!(release.send(()).is_ok());
        socket.flush_owned().await;

        if expired {
            assert_eq!(
                peer.recv_from(&mut [0; 2048]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            let state = socket.owned_test_state().unwrap();
            assert_eq!((state.0, state.2, state.3), (0, 0, 0));
            assert_eq!(state.1, 0);
            assert_eq!(socket.owned_failure(), None);
        } else {
            let mut bytes = [0; 2048];
            let (length, _) = peer.recv_from(&mut bytes).unwrap();
            assert_eq!(
                Message::from_bytes(&bytes[..length])
                    .unwrap()
                    .transaction_id,
                tid
            );
            let state = socket.owned_test_state().unwrap();
            assert_eq!((state.0, state.2, state.3), (0, 1, 1));
            assert_eq!(state.1, 0);
            assert_eq!(socket.owned_failure(), None);
            socket.cancel_owned_operation(operation);
        }
        assert_eq!(socket.owned_test_state(), Some((0, 0, 0, 0)));
    }
}

#[test]
fn the_request_timeout_starts_at_the_floor_and_is_capped() {
    let mut requests = super::InflightRequests::new();
    assert_eq!(requests.request_timeout(), Duration::from_millis(500));
    requests.estimated_rtt = Duration::from_secs(30);
    requests.deviation_rtt = Duration::from_secs(10);
    assert_eq!(requests.request_timeout(), super::MAX_REQUEST_TIMEOUT);
    assert_eq!(super::MAX_REQUEST_TIMEOUT, Duration::from_secs(2));
}

#[test]
fn expired_requests_cannot_stretch_the_request_timeout_past_the_cap() {
    // Leaf FIX-3d: an expired request feeds the RTT estimate with an age at least as long as the
    // timeout, so the timeout used to climb with every dead node of a lookup round.
    let mut requests = super::InflightRequests::new();
    let to = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9);
    let age = Duration::from_millis(2_500);
    for _ in 0..40 {
        let tid = requests.add(to);
        let index = requests.find_by_tid(tid).expect("registered request");
        requests.requests[index].sent_at = std::time::Instant::now()
            .checked_sub(age)
            .expect("monotonic clock reads more than the request age");
        assert!(requests.get(tid).is_none(), "a request older than the cap is expired");
        assert!(requests.remove(tid).is_some());
        assert!(requests.request_timeout() <= super::MAX_REQUEST_TIMEOUT);
    }
    let fresh = requests.add(to);
    assert!(requests.get(fresh).is_some(), "the cap does not expire a fresh request");
}

fn aged_request(requests: &mut super::InflightRequests, age: Duration) -> u32 {
    let tid = requests.add(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9));
    let index = requests.find_by_tid(tid).expect("registered request");
    requests.requests[index].sent_at = std::time::Instant::now()
        .checked_sub(age)
        .expect("monotonic clock reads more than the request age");
    tid
}

#[test]
fn a_forgotten_request_does_not_move_the_rtt_estimate_but_an_answer_does() {
    // Leaf FIX-3e: a timeout is not a round-trip sample.
    let mut requests = super::InflightRequests::new();
    let silent = aged_request(&mut requests, Duration::from_millis(1_500));
    requests.forget(silent);
    assert!(requests.find_by_tid(silent).is_err(), "the request is gone");
    assert_eq!(requests.request_timeout(), Duration::from_millis(500));
    requests.forget(silent);
    assert_eq!(requests.request_timeout(), Duration::from_millis(500));
    let answered = aged_request(&mut requests, Duration::from_millis(1_500));
    assert!(requests.remove(answered).is_some());
    assert!(requests.request_timeout() > Duration::from_millis(500));
}

#[tokio::test]
async fn expired_owned_requests_do_not_feed_the_request_timeout() {
    // Leaf FIX-3e: each dead node of a lookup round fed its age to the estimate, so the timeout
    // grew round after round (2 to 9 s rounds on the live DHT).
    let (_peer, destination) = capture();
    let mut socket = owned_socket();
    let operation = new_operation(&mut socket);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    socket.register_owned_deadline(operation, deadline).unwrap();
    for _ in 0..8 {
        socket.request_owned(destination, ping(), operation).unwrap();
    }
    socket.flush_owned().await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    socket.expire_owned_requests(Duration::from_millis(500));
    let state = socket.owned_test_state().unwrap();
    assert_eq!((state.2, state.3), (0, 0), "the expired requests are released");
    assert_eq!(socket.owned_request_timeout(&ping()), Duration::from_millis(500));
}

#[tokio::test]
async fn remote_get_timeout_exceeds_ping_timeout() {
    let (_, destination) = capture();
    let mut socket = owned_socket();
    let operation = new_operation(&mut socket);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    socket.register_owned_deadline(operation, deadline).unwrap();
    let get = RequestSpecific {
        requester_id: Id::from([1_u8; 20]),
        request_type: RequestTypeSpecific::GetValue(crate::common::GetValueRequestArguments {
            target: Id::from([9_u8; 20]), seq: None, salt: None,
        }),
    };
    let get_tid = socket.request_owned(destination, get.clone(), operation).unwrap();
    let reflexive_get = RequestSpecific {
        requester_id: Id::from([1_u8; 20]),
        request_type: RequestTypeSpecific::GetValue(crate::common::GetValueRequestArguments {
            target: Id::from([1_u8; 20]), seq: None, salt: None,
        }),
    };
    let reflexive_get_tid = socket
        .request_owned(destination, reflexive_get.clone(), operation)
        .unwrap();
    let ping_tid = socket.request_owned(destination, ping(), operation).unwrap();
    socket.flush_owned().await;
    assert_eq!(socket.owned_request_timeout(&get), Duration::from_millis(900));
    assert_eq!(
        socket.owned_request_timeout(&reflexive_get),
        Duration::from_millis(500)
    );
    assert_eq!(socket.owned_request_timeout(&ping()), Duration::from_millis(500));
    socket.set_owned_request_age(get_tid, Duration::from_millis(850));
    socket.set_owned_request_age(reflexive_get_tid, Duration::from_millis(500));
    socket.set_owned_request_age(ping_tid, Duration::from_millis(500));
    socket.maintain_owned_requests();
    assert!(socket.owned_inflight(get_tid));
    assert!(!socket.owned_inflight(reflexive_get_tid));
    assert!(!socket.owned_inflight(ping_tid));
    socket.set_owned_request_age(get_tid, Duration::from_millis(900));
    socket.maintain_owned_requests();
    assert!(!socket.owned_inflight(get_tid));
}

#[tokio::test]
async fn cancelled_owned_requests_do_not_feed_the_request_timeout() {
    let (_peer, destination) = capture();
    let mut socket = owned_socket();
    let operation = new_operation(&mut socket);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    socket.register_owned_deadline(operation, deadline).unwrap();
    let tids: Vec<u32> = (0..8)
        .map(|_| socket.request_owned(destination, ping(), operation).unwrap())
        .collect();
    socket.flush_owned().await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    socket.cancel_owned_transactions(&tids);
    assert_eq!(socket.owned_request_timeout(&ping()), Duration::from_millis(500));
}

#[tokio::test]
async fn the_owned_socket_reports_its_request_timeout_and_round_cap() {
    let socket = owned_socket();
    assert_eq!(socket.owned_request_timeout(&ping()), Duration::from_millis(500));
    assert_eq!(socket.owned_round_cap(false), 6);
    assert_eq!(socket.owned_round_cap(true), 3);
}

#[test]
fn an_owned_get_operation_admits_six_rounds_and_then_refuses() {
    let mut resources = super::resources::SocketResources::default();
    let operation = resources.allocate_operation().unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    resources.register_owned_deadline(operation, deadline).unwrap();
    let cap = super::resources::OWNED_GET_ROUNDS;
    assert_eq!(cap, 6);
    for round in 1..=cap {
        assert_eq!(resources.admit_owned_get_round(operation), Ok(round));
    }
    assert_eq!(
        resources.admit_owned_get_round(operation),
        Err(ResourceError::DeadlineExceeded)
    );
    assert_eq!(resources.owned_get_rounds(operation), cap);
    assert_eq!(resources.owned_deadline(operation), Some(deadline));
}

#[test]
fn an_operation_without_a_registered_deadline_admits_no_round() {
    let mut resources = super::resources::SocketResources::default();
    let operation = resources.allocate_operation().unwrap();
    assert_eq!(
        resources.admit_owned_get_round(operation),
        Err(ResourceError::DeadlineExceeded)
    );
}

#[test]
fn request_state_counts_departed_and_queued_requests_and_skips_unknown_ones() {
    let mut resources = super::resources::SocketResources::default();
    let operation = resources.allocate_operation().unwrap();
    let to = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 6881);
    for tid in 1..=3 {
        resources.admit_rpc(tid, operation, to).unwrap();
    }
    assert_eq!(resources.request_state(&[1, 2, 3]), (0, 3));
    assert!(resources.rpc_sent(1));
    assert_eq!(resources.request_state(&[1, 2, 3, 99]), (1, 2));
    assert!(resources.complete_rpc(1, to));
    assert_eq!(resources.request_state(&[1, 2, 3]), (0, 2));
    assert_eq!(resources.request_state(&[]), (0, 0));
}

#[tokio::test]
async fn next_request_expiry_is_the_earliest_departed_request_expiry() {
    tokio::time::pause();
    let mut resources = super::resources::SocketResources::default();
    let operation = resources.allocate_operation().unwrap();
    let to = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 6881);
    let start = tokio::time::Instant::now();
    resources.admit_rpc_classified(1, operation, to, false).unwrap();
    resources.admit_rpc_classified(2, operation, to, true).unwrap();
    assert_eq!(
        resources.next_request_expiry(Duration::from_millis(500), Duration::from_millis(900)),
        None
    );
    assert!(resources.rpc_sent(1));
    assert!(resources.rpc_sent(2));
    assert_eq!(
        resources.next_request_expiry(Duration::from_millis(500), Duration::from_millis(900)),
        Some(start + Duration::from_millis(500))
    );
    assert!(resources.expire_rpc(1));
    assert_eq!(
        resources.next_request_expiry(Duration::from_millis(500), Duration::from_millis(900)),
        Some(start + Duration::from_millis(900))
    );
    assert!(resources.expire_rpc(2));
    assert_eq!(
        resources.next_request_expiry(Duration::from_millis(500), Duration::from_millis(900)),
        None
    );
}
