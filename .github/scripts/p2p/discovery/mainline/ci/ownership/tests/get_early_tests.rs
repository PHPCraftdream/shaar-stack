// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Leaf GET-EARLY-1 slice G1: the resolver freshness hint reaches the iterative query
//! and is recorded per query; no early stop, round, or result behavior changes.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::actor::Actor;
use crate::actor::socket::KrpcSocket;
use crate::common::{GetValueRequestArguments, Id, MutableItem, Node};
use crate::core::Response;
use crate::core::iterative_query::{GetRequestSpecific, IterativeQuery};
use crate::resource::{FreshnessHint, StoreBudget};
use tokio::sync::oneshot;

fn mutable_response(seq: i64, length: usize) -> Response {
    let value = vec![0x5a; length];
    let item = MutableItem::new_signed_unchecked([0x11; 32], [0x22; 64], &value, seq, None);
    Response::Mutable(item)
}

fn owned_socket() -> KrpcSocket {
    let mut socket = KrpcSocket::client().expect("KRPC test socket");
    socket.enable_owned_resources();
    socket
}

fn query(socket: &mut KrpcSocket, budget: &Arc<StoreBudget>) -> IterativeQuery {
    let mut query = IterativeQuery::new(
        Id::from([0_u8; 20]),
        Id::from([1_u8; 20]),
        GetRequestSpecific::GetValue(GetValueRequestArguments {
            target: Id::from([1_u8; 20]),
            seq: None,
            salt: None,
        }),
    );
    let operation = socket.allocate_operation().expect("operation");
    socket
        .register_owned_deadline(
            operation,
            tokio::time::Instant::now() + Duration::from_secs(30),
        )
        .expect("register default operation deadline");
    query.enable_owned(operation, Arc::clone(budget));
    query
}

fn constant_hint(accept: bool) -> FreshnessHint {
    FreshnessHint::new(move |_item: &MutableItem| accept)
}

/// Receives the request a visit sent to `capture` and answers it through the socket.
async fn answer_request(
    socket: &mut KrpcSocket,
    capture: &tokio::net::UdpSocket,
    from: SocketAddrV4,
) {
    let mut buffer = [0_u8; 4096];
    socket.flush_owned().await;
    let (length, _) = tokio::time::timeout(Duration::from_secs(2), capture.recv_from(&mut buffer)).await.expect("request timeout").expect("receive request");
    let request = crate::common::Message::from_bytes(&buffer[..length]).expect("decode request");
    assert!(socket.accept_owned_response(request.transaction_id, from));
}

/// Runs an owned walk round by round to the round cap with the given hint, storing one
/// mutable response per round, and reports (rounds, first recorded fresh round, stored
/// item summaries as (seq, key, signature, value, salt)).
async fn walk_with_hint(
    hint: Option<FreshnessHint>,
) -> (usize, Option<u8>, Vec<(i64, Vec<u8>, Vec<u8>, Vec<u8>, Option<Vec<u8>>)>) {
    let budget = Arc::new(StoreBudget::default());
    let mut socket = owned_socket();
    let mut query = query(&mut socket, &budget);
    query.set_fresh_hint(hint);
    let operation = query.operation().expect("owned operation");
    let cap = usize::from(socket.owned_round_cap(false));

    let mut captures = Vec::new();
    for _ in 0..cap {
        captures.push(
            tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("loopback peer"),
        );
    }
    let destinations: Vec<SocketAddrV4> = captures
        .iter()
        .map(|capture| match capture.local_addr().unwrap() {
            std::net::SocketAddr::V4(address) => address,
            std::net::SocketAddr::V6(_) => unreachable!("IPv4 peer"),
        })
        .collect();

    query.visit(&mut socket, destinations[0]);
    answer_request(&mut socket, &captures[0], destinations[0]).await;
    assert_eq!(socket.owned_get_rounds(operation), 1);
    // Round 1 answered: keep another round possible so the query must stay unfinished.
    query.add_candidate(Node::new(Id::from([2_u8; 20]), destinations[1]));
    assert!(!query.is_done(&socket));

    let base = tokio::time::Instant::now();
    for round in 1..cap {
        let scheduled = base + Duration::from_secs(round as u64);
        query.visit_closest_at(&mut socket, scheduled);
        query.visit_closest_at(&mut socket, scheduled + Duration::from_millis(200));
        answer_request(&mut socket, &captures[round], destinations[round]).await;
        assert_eq!(usize::from(socket.owned_get_rounds(operation)), round + 1);
        query.response(destinations[round], mutable_response(5, 100));
        if round + 1 < cap {
            // Still below the cap: seed the next round's candidate and assert unfinished,
            // hinted or not, so an is_done-only early stop is detected counterfactually.
            query.add_candidate(Node::new(
                Id::from([round as u8 + 2; 20]),
                destinations[round + 1],
            ));
            assert!(!query.is_done(&socket));
        } else {
            // Final admitted round reached: with no candidate left, the query is done.
            assert!(query.is_done(&socket));
        }
    }
    assert_eq!(usize::from(socket.owned_get_rounds(operation)), cap);
    let stored = query
        .responses()
        .iter()
        .filter_map(|response| match response {
            Response::Mutable(item) => Some((
                item.seq(),
                item.key().to_vec(),
                item.signature().to_vec(),
                item.value().to_vec(),
                item.salt().map(|salt| salt.to_vec()),
            )),
            _ => None,
        })
        .collect::<Vec<_>>();
    (
        usize::from(socket.owned_get_rounds(operation)),
        query.first_fresh_round(),
        stored,
    )
}

/// (a) The hint runs once per stored item and the first accepted item records its round.
#[tokio::test]
async fn hint_runs_once_per_stored_item_and_first_true_records_the_round() {
    let budget = Arc::new(StoreBudget::default());
    let mut socket = owned_socket();
    let mut query = query(&mut socket, &budget);
    // Atomic call count plus a seen-sequence bitmask; no locking (hint contract).
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(AtomicUsize::new(0));
    let (count, seen_bits) = (Arc::clone(&calls), Arc::clone(&seen));
    query.set_fresh_hint(Some(FreshnessHint::new(move |item: &MutableItem| {
        let seq = item.seq();
        count.fetch_add(1, Ordering::Relaxed);
        if (1..=3).contains(&seq) {
            seen_bits.fetch_or(1 << seq, Ordering::Relaxed);
        }
        seq >= 2
    })));

    let peer = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback peer");
    let destination = match peer.local_addr().unwrap() {
        std::net::SocketAddr::V4(address) => address,
        std::net::SocketAddr::V6(_) => unreachable!("IPv4 peer"),
    };
    query.visit(&mut socket, destination);
    answer_request(&mut socket, &peer, destination).await;
    assert_eq!(socket.owned_get_rounds(query.operation().unwrap()), 1);

    let from = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1);
    query.response(from, mutable_response(1, 100));
    query.response(from, mutable_response(2, 100));
    query.response(from, mutable_response(3, 100));

    assert_eq!(calls.load(Ordering::Relaxed), 3);
    assert_eq!(seen.load(Ordering::Relaxed), (1 << 1) | (1 << 2) | (1 << 3));
    assert_eq!(query.responses().len(), 3);
    assert_eq!(query.first_fresh_round(), Some(1));
    assert_eq!(query.owner_error(), None);
}

/// (b) A rejected item stores no round, and the walk keeps its rounds and stored results.
#[tokio::test]
async fn rejected_hint_records_no_round_and_keeps_rounds_and_results() {
    let (hinted_rounds, hinted_fresh, hinted_stored) =
        walk_with_hint(Some(constant_hint(false))).await;
    let (plain_rounds, plain_fresh, plain_stored) = walk_with_hint(None).await;
    assert_eq!(hinted_rounds, plain_rounds);
    assert_eq!(hinted_fresh, None);
    assert_eq!(plain_fresh, None);
    assert_eq!(hinted_stored, plain_stored);
    assert!(!hinted_stored.is_empty());
}

/// (c) A query without a hint never records a fresh round.
#[tokio::test]
async fn no_hint_never_records_a_fresh_round() {
    let budget = Arc::new(StoreBudget::default());
    let mut socket = owned_socket();
    let mut query = query(&mut socket, &budget);
    let from = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4);
    query.response(from, mutable_response(7, 100));
    assert!(!query.fresh_hint_is_present());
    assert_eq!(query.first_fresh_round(), None);
    assert_eq!(query.responses().len(), 1);
    assert_eq!(query.owner_error(), None);
}

/// Join rule (unit level): only an identical hint (same Arc) survives a join, in both orders.
#[test]
fn join_rule_keeps_only_identical_hints_in_both_orders() {
    let first = constant_hint(true);
    let second = constant_hint(true);
    let mut query = IterativeQuery::new(
        Id::from([0_u8; 20]),
        Id::from([1_u8; 20]),
        GetRequestSpecific::GetValue(GetValueRequestArguments {
            target: Id::from([1_u8; 20]),
            seq: None,
            salt: None,
        }),
    );
    // Unhinted walk joined by a hinted consumer keeps no hint.
    query.join_fresh_hint(Some(&first));
    assert!(!query.fresh_hint_is_present());
    // Hinted walk joined by a different hint loses it.
    query.set_fresh_hint(Some(first.clone()));
    query.join_fresh_hint(Some(&second));
    assert!(!query.fresh_hint_is_present());
    // Hinted walk joined by the identical hint keeps it.
    query.set_fresh_hint(Some(first.clone()));
    query.join_fresh_hint(Some(&first));
    assert!(query.fresh_hint_is_present());
    // Hinted walk joined without a hint loses it.
    query.join_fresh_hint(None);
    assert!(!query.fresh_hint_is_present());
}

fn captured_peer() -> (tokio::net::UdpSocket, SocketAddrV4) {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("capture peer bind");
    socket
        .set_nonblocking(true)
        .expect("Tokio requires nonblocking socket");
    let address = match socket.local_addr().expect("capture peer address") {
        std::net::SocketAddr::V4(address) => address,
        std::net::SocketAddr::V6(_) => unreachable!("IPv4 capture bind"),
    };
    (
        tokio::net::UdpSocket::from_std(socket).expect("register capture peer"),
        address,
    )
}

fn actor(bootstrap: SocketAddrV4) -> Actor {
    let mut actor = Actor::new_numeric(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        vec![bootstrap].into_boxed_slice(),
    )
    .expect("numeric bounded actor");
    actor
        .enable_owned_resources()
        .expect("enable actual actor budget");
    actor
}

fn target(seed: u8) -> Id {
    let mut bytes = [0; 20];
    bytes[19] = seed;
    Id::from(bytes)
}

/// (d) A hinted admission that must wait is requeued and the created walk keeps the hint.
#[tokio::test]
async fn hint_survives_deferred_admission_and_reaches_the_query() {
    let (_peer, bootstrap) = captured_peer();
    let mut actor = actor(bootstrap);
    let budget = actor.owned_request_budget();
    let mut active = Vec::new();
    for seed in 1..=8 {
        let (sender, receiver) = oneshot::channel();
        actor.owned_admission_until(
            target(seed),
            sender,
            tokio::time::Instant::now() + Duration::from_secs(30),
            budget.acquire().unwrap(),
        );
        match receiver.await.expect("active admission") {
            crate::resource::RequestReply::Ready(result) => active.push(result),
            crate::resource::RequestReply::Error(error) => {
                panic!("unexpected admission error: {error:?}")
            }
        }
    }
    let hinted = target(9);
    let hint = constant_hint(true);
    let (sender, mut receiver) = oneshot::channel();
    actor.owned_admission_until_hinted(
        hinted,
        sender,
        tokio::time::Instant::now() + Duration::from_secs(30),
        budget.acquire().unwrap(),
        Some(hint),
    );
    assert!(matches!(
        receiver.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(!actor.owned_fresh_hint_present(&hinted));

    drop(active.remove(0));
    actor.tick_owned();
    // Promotion must answer with the walk's charged result, and the walk keeps the hint.
    let crate::resource::RequestReply::Ready(promoted) =
        receiver.try_recv().expect("deferred admission promoted")
    else {
        panic!("deferred admission did not answer with a ready result");
    };
    assert!(actor.owned_fresh_hint_present(&hinted));
    drop((promoted, active, actor, receiver));
}

/// (e) A shared walk ends without a hint for both join orders, and a distinct-hint
/// join also clears; only the identical-hint join keeps it.
#[tokio::test]
async fn shared_walk_ends_without_hint_in_both_join_orders() {
    let (_peer, bootstrap) = captured_peer();
    let shared_target = target(20);
    let first_hint = constant_hint(true);
    let second_hint = constant_hint(true);

    /// Admission helper: `hint` of `None` means the unhinted `owned_admission_until` entry.
    /// It returns the admitted walk's ready `ChargedResultReceiver` so the caller keeps the
    /// result lease alive until the joining assertions have run.
    async fn admit(
        actor: &mut Actor,
        target: Id,
        budget: &std::sync::Arc<crate::resource::RequestBudget>,
        hint: Option<&FreshnessHint>,
    ) -> crate::resource::ChargedResultReceiver {
        let (sender, receiver) = oneshot::channel();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        match hint {
            Some(hint) => actor.owned_admission_until_hinted(
                target,
                sender,
                deadline,
                budget.acquire().unwrap(),
                Some(hint.clone()),
            ),
            None => actor.owned_admission_until(target, sender, deadline, budget.acquire().unwrap()),
        }
        let crate::resource::RequestReply::Ready(result) =
            receiver.await.expect("admission reply dropped before join")
        else {
            panic!("admission failed to join the shared walk");
        };
        result
    }

    // Order 1: hinted walk first, then an unhinted consumer joins.
    let mut first = actor(bootstrap);
    let budget = first.owned_request_budget();
    let first_get = admit(&mut first, shared_target, &budget, Some(&first_hint)).await;
    let joiner = admit(&mut first, shared_target, &budget, None).await;
    assert_eq!(first.owned_walk_hint_state(&shared_target), Some(false));
    drop((first_get, joiner, first));

    // Order 2: unhinted walk first, then a hinted consumer joins.
    let mut second = actor(bootstrap);
    let budget = second.owned_request_budget();
    let second_get = admit(&mut second, shared_target, &budget, None).await;
    let hinted_join = admit(&mut second, shared_target, &budget, Some(&first_hint)).await;
    assert_eq!(second.owned_walk_hint_state(&shared_target), Some(false));
    drop((second_get, hinted_join, second));

    // Distinct-hint join also clears the walk.
    let mut third = actor(bootstrap);
    let budget = third.owned_request_budget();
    let third_get = admit(&mut third, shared_target, &budget, Some(&first_hint)).await;
    let distinct_join = admit(&mut third, shared_target, &budget, Some(&second_hint)).await;
    assert_eq!(third.owned_walk_hint_state(&shared_target), Some(false));
    drop((third_get, distinct_join, third));

    // Control: a walk joined twice with the identical hint keeps it.
    let mut fourth = actor(bootstrap);
    let budget = fourth.owned_request_budget();
    let fourth_get = admit(&mut fourth, shared_target, &budget, Some(&first_hint)).await;
    let identical_join = admit(&mut fourth, shared_target, &budget, Some(&first_hint)).await;
    assert_eq!(fourth.owned_walk_hint_state(&shared_target), Some(true));
    drop((fourth_get, identical_join, fourth));
}

/// PUT admission items share the GET walk's operation: the walk the PUT path starts or
/// joins must end without a hint in both orders, and both admissions must succeed.
fn put_item() -> MutableItem {
    MutableItem::new(
        &ed25519_dalek::SigningKey::from_bytes(&[0x71; 32]),
        b"shared walk join",
        1,
        None,
    )
}

/// The signed record the receipt harness serves in every round; its target names the walk.
fn walk_item() -> MutableItem {
    MutableItem::new(
        &ed25519_dalek::SigningKey::from_bytes(&[0x77; 32]),
        b"receipt walk",
        1,
        None,
    )
}

#[tokio::test]
async fn put_join_clears_a_hinted_walk_and_a_hinted_get_join_clears_the_put_walk() {
    let (_peer, bootstrap) = captured_peer();
    let item = put_item();
    let shared_target = *item.target();
    let hint = constant_hint(true);

    // Order 1: hinted GET first, then a PUT joins the walk; the hint must clear.
    let mut get_first = actor(bootstrap);
    let budget = get_first.owned_request_budget();
    let (get_sender, mut get_receiver) = oneshot::channel();
    get_first.owned_admission_until_hinted(
        shared_target,
        get_sender,
        tokio::time::Instant::now() + Duration::from_secs(30),
        budget.acquire().unwrap(),
        Some(hint.clone()),
    );
    // Capacity is free, so admission answers synchronously with the walk's charged result;
    // keep that result alive until after the PUT join.
    let crate::resource::RequestReply::Ready(get_result) =
        get_receiver.try_recv().expect("hinted GET admission answered")
    else {
        panic!("hinted GET admission did not answer with a ready result");
    };
    assert!(get_first.owned_fresh_hint_present(&shared_target));
    let (reply, mut reply_rx) = oneshot::channel();
    let (cleanup, _cleanup_rx) = oneshot::channel();
    let (cancel, cancel_rx) = oneshot::channel();
    let now = tokio::time::Instant::now();
    get_first.owned_put_admission_until(
        shared_target,
        put_item(),
        reply,
        cleanup,
        cancel_rx,
        now + Duration::from_secs(300),
        budget.acquire().unwrap(),
    );
    get_first.maintain_owned_puts_at(now);
    let charged = reply_rx
        .try_recv()
        .expect("PUT admitted")
        .expect("PUT admission succeeded");
    // The PUT joined the hinted walk (an active PUT on the walk's operation), so the
    // walk keeps no hint; the GET result stays held.
    assert_eq!(
        get_first.owned_walk_hint_state(&shared_target),
        Some(false),
        "PUT join must clear the hinted walk's hint"
    );
    assert!(
        get_first.owned_put_joins_active_walk_for_test(&shared_target),
        "PUT must be active on the shared walk's operation"
    );
    drop((get_result, charged, cancel, get_receiver, get_first));

    // Order 2: PUT first (its GET path starts an unhinted walk), then a hinted GET joins.
    let mut put_first = actor(bootstrap);
    let budget = put_first.owned_request_budget();
    let (reply, mut reply_rx) = oneshot::channel();
    let (cleanup, _cleanup_rx) = oneshot::channel();
    let (cancel, cancel_rx) = oneshot::channel();
    let now = tokio::time::Instant::now();
    put_first.owned_put_admission_until(
        shared_target,
        put_item(),
        reply,
        cleanup,
        cancel_rx,
        now + Duration::from_secs(300),
        budget.acquire().unwrap(),
    );
    put_first.maintain_owned_puts_at(now);
    let charged = reply_rx
        .try_recv()
        .expect("PUT admitted")
        .expect("PUT admission succeeded");
    let (get_sender, mut get_receiver) = oneshot::channel();
    put_first.owned_admission_until_hinted(
        shared_target,
        get_sender,
        tokio::time::Instant::now() + Duration::from_secs(30),
        budget.acquire().unwrap(),
        Some(hint.clone()),
    );
    // The hinted GET joined the PUT's walk, so the hint cleared and the PUT is active
    // on that same walk's operation.
    let crate::resource::RequestReply::Ready(get_result) =
        get_receiver.try_recv().expect("hinted GET join answered")
    else {
        panic!("hinted GET join did not answer with a ready result");
    };
    assert_eq!(
        put_first.owned_walk_hint_state(&shared_target),
        Some(false),
        "GET join must clear the PUT walk's hint"
    );
    assert!(
        put_first.owned_put_joins_active_walk_for_test(&shared_target),
        "PUT must be active on the shared walk's operation"
    );
    drop((get_result, charged, cancel, get_receiver, put_first));
}

/// (f) A walk whose first item is accepted still runs the same six-round cap.
#[tokio::test]
async fn hinted_walk_runs_the_same_round_cap_as_the_plain_walk() {
    let (fresh_rounds, fresh_first, fresh_stored) = walk_with_hint(Some(constant_hint(true))).await;
    let (plain_rounds, plain_first, plain_stored) = walk_with_hint(None).await;
    assert_eq!(fresh_rounds, plain_rounds);
    assert_eq!(fresh_rounds, 6);
    assert_eq!(fresh_first, Some(2));
    assert_eq!(plain_first, None);
    assert_eq!(fresh_stored, plain_stored);
}

/// Receives the single walk request the actor sent to `peer` (maintenance is disabled, so
/// no unrelated datagrams can precede it) and fails the case on anything but a GET.
async fn receive_walk_request(
    peer: &tokio::net::UdpSocket,
) -> (crate::common::Message, SocketAddrV4) {
    let mut buffer = [0_u8; 4096];
    let (length, source) =
        tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buffer))
            .await
            .expect("walk request arrives")
            .expect("capture peer receives datagram");
    let message = crate::common::Message::from_bytes(&buffer[..length]).expect("decode request");
    assert!(
        matches!(
            &message.message_type,
            crate::common::MessageType::Request(crate::common::RequestSpecific {
                request_type: crate::common::RequestTypeSpecific::GetValue(_),
                ..
            })
        ),
        "unexpected non-GET request datagram"
    );
    let source = match source {
        std::net::SocketAddr::V4(address) => address,
        std::net::SocketAddr::V6(_) => unreachable!("actor uses an IPv4 socket"),
    };
    (message, source)
}

/// Receives the walk response the peer sent back to the actual actor socket.
async fn receive_walk_response(actor: &mut Actor) -> (crate::common::Message, SocketAddrV4) {
    tokio::time::timeout(Duration::from_secs(2), actor.owned_test_socket().recv_from()).await.expect("actual walk response arrives at actor").expect("socket accepts expected response")
}

/// Receipt harness (g): drives one real owned walk over loopback UDP to the six-round cap
/// with `start_paused` clock advances (no sleeps). Every round but the last answers with a
/// real signed mutable record plus one fresh referral, so the walk cannot end early. Returns the actual completion receipt and the round
/// count the actor admitted.
async fn walked_completion(hint: Option<FreshnessHint>) -> (crate::resource::OwnedQueryCompletion, u8) {
    let captures: Vec<(tokio::net::UdpSocket, SocketAddrV4)> =
        (0..6).map(|_| captured_peer()).collect();
    let mut actor = actor(captures[0].1);
    // Disable periodic maintenance so its FindNode traffic cannot be mistaken for a walk request.
    actor.owned_disable_maintenance_for_test();
    let item = walk_item();
    let walk_target = *item.target();
    let budget = actor.owned_request_budget();
    let (sender, mut admission) = oneshot::channel();
    actor.owned_admission_until_hinted(
        walk_target,
        sender,
        tokio::time::Instant::now() + Duration::from_secs(30),
        budget.acquire().unwrap(),
        hint,
    );
    let crate::resource::RequestReply::Ready(mut result) =
        admission.try_recv().expect("walk admitted synchronously")
    else {
        panic!("walk admission did not answer with a ready result");
    };

    for round in 1..=6_usize {
        actor.owned_test_socket().flush_owned().await;
        let (request, source) = receive_walk_request(&captures[round - 1].0).await;
        let actor_addr = actor.owned_test_socket().local_addr();
        let tid = request.transaction_id;
        assert!(matches!(&request.message_type,
            crate::common::MessageType::Request(crate::common::RequestSpecific {
                request_type: crate::common::RequestTypeSpecific::GetValue(arguments),
                ..
            }) if arguments.target == walk_target),
            "round {round} request must be a GetValue for the walk target");
        assert!(
            actor.owned_test_socket().owned_inflight(&tid),
            "round {round} tid {tid} must still be inflight before the response"
        );
        assert_eq!(source, actor_addr, "round {round} request must originate at the actor's own socket");
        let capture_addr = match captures[round - 1].0.local_addr().unwrap() { std::net::SocketAddr::V4(a) => a, _ => unreachable!("IPv4 capture") };
        assert_eq!(captures[round - 1].1, capture_addr, "response capture must be the addressed peer");
        let nodes = if round < 6 {
            Some(
                vec![Node::new(Id::from([0xA0 + round as u8; 20]), captures[round].1)]
                    .into_boxed_slice(),
            )
        } else {
            None
        };
        let response = crate::common::Message {
            transaction_id: request.transaction_id,
            version: Some([82, 83, 0, 6]),
            requester_ip: None,
            message_type: crate::common::MessageType::Response(
                crate::common::ResponseSpecific::GetMutable(
                    crate::common::GetMutableResponseArguments {
                        responder_id: Id::from([0xB0 + round as u8; 20]),
                        token: vec![0x61, 0x62].into_boxed_slice(),
                        nodes,
                        v: item.value().to_vec().into_boxed_slice(),
                        k: *item.key(),
                        seq: item.seq(),
                        sig: *item.signature(),
                    },
                ),
            ),
            read_only: false,
        };
        assert_eq!(response.transaction_id, tid, "response must echo the request tid");
        assert_eq!(source, actor_addr, "response must go to the verified actor source");
        let response_bytes = response.to_bytes().expect("encode KRPC response");
        // Race the response against the actor's receive: no delayed-receive expiry window.
        let ((decoded, from), sent) = tokio::join!(receive_walk_response(&mut actor), captures[round - 1].0.send_to(&response_bytes, source));
        sent.expect("send walk response");
        actor.process_owned_publication_message(decoded, from);
        if round < 6 {
            // tick_owned evaluates is_done and sends completions, so tick before these assertions.
            actor.tick_owned();
            assert!(
                matches!(result.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty)),
                "round {round} must not complete the walk"
            );
            assert!(
                actor.owned_walk_active(&walk_target),
                "round {round} walk must remain active"
            );
            tokio::time::advance(Duration::from_millis(250)).await;
            actor.tick_owned(); // schedules the next round; never visits in the same tick
            tokio::time::advance(Duration::from_millis(250)).await; actor.tick_owned(); // admits and visits the next round
            assert_eq!(actor.owned_walk_rounds(&walk_target), Some(round as u8 + 1));
        }
    }
    assert_eq!(actor.owned_walk_rounds(&walk_target).expect("cap round reached"), 6);
    actor.tick_owned();
    // No actor task remains to drive an awaited receiver: require the completion now.
    let completion = match result.try_recv() {
        Ok(Ok(completion)) => completion,
        other => panic!("six-round completion must be ready after the cap tick: {other:?}"),
    };
    assert!(completion.network_completed());
    drop((actor, admission, captures));
    (completion, 6)
}

/// (g) Hinted and plain real walks both run the same six rounds and deliver equal actual
/// completion receipts with the same nonempty stored records, only at the cap.
#[tokio::test(start_paused = true)]
async fn hinted_and_plain_walks_deliver_equal_receipts_after_the_same_six_rounds() {
    let (hinted_completion, hinted_rounds) = walked_completion(Some(constant_hint(true))).await;
    let (plain_completion, plain_rounds) = walked_completion(None).await;
    assert_eq!(hinted_rounds, plain_rounds);
    assert_eq!(hinted_rounds, 6);
    assert_eq!(hinted_completion, plain_completion);
    assert!(hinted_completion.network_completed());
    assert!(!hinted_completion.items().is_empty());
    assert_eq!(hinted_completion.items().len(), 6);
    assert_eq!(plain_completion.items().len(), 6);
}
