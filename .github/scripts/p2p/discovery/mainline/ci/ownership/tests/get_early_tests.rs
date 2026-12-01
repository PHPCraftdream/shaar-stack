// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Leaf GET-EARLY-1 slice G2: the freshness hint ends an owned record GET one round
//! after the round that stored its first accepted item (the effective cap); every
//! other walk keeps the present cap.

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
    query_for(socket, budget, Id::from([0_u8; 20]), Id::from([1_u8; 20]))
}

fn query_for(
    socket: &mut KrpcSocket,
    budget: &Arc<StoreBudget>,
    requester: Id,
    target: Id,
) -> IterativeQuery {
    let mut query = IterativeQuery::new(
        requester,
        target,
        GetRequestSpecific::GetValue(GetValueRequestArguments {
            target,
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

fn seq_hint(from: i64) -> FreshnessHint {
    FreshnessHint::new(move |item: &MutableItem| item.seq() >= from)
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

/// Runs an owned walk round by round to the walk's effective cap with the given hint,
/// storing one mutable response per round with `seq` equal to the round it was stored
/// in (the first request's response is stored as round 1, right after its answer), and
/// reports (rounds, requests sent and received, first recorded fresh round, stored item
/// summaries as (seq, key, signature, value, salt)). `maintenance` flags
/// the walk as maintenance (requester equals target), whose present cap is three
/// rounds.
async fn walk_with_hint(
    hint: Option<FreshnessHint>,
    maintenance: bool,
) -> (usize, usize, Option<u8>, Vec<(i64, Vec<u8>, Vec<u8>, Vec<u8>, Option<Vec<u8>>)>) {
    let budget = Arc::new(StoreBudget::default());
    let mut socket = owned_socket();
    let mut query = if maintenance {
        query_for(&mut socket, &budget, Id::from([1_u8; 20]), Id::from([1_u8; 20]))
    } else {
        query(&mut socket, &budget)
    };
    query.set_fresh_hint(hint);
    let operation = query.operation().expect("owned operation");

    let mut captures = Vec::new();
    for _ in 0..usize::from(socket.owned_round_cap(false)) {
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
    query.response(destinations[0], mutable_response(1, 100));
    let mut requests_sent = 1_usize;
    assert_eq!(socket.owned_get_rounds(operation), 1);
    query.add_candidate(Node::new(Id::from([2_u8; 20]), destinations[1]));

    let base = tokio::time::Instant::now();
    let mut round = 1_u8;
    loop {
        if usize::from(socket.owned_get_rounds(operation))
            >= usize::from(query.owned_effective_round_cap(&socket))
        {
            break;
        }
        let scheduled = base + Duration::from_secs(round as u64);
        query.visit_closest_at(&mut socket, scheduled);
        query.visit_closest_at(&mut socket, scheduled + Duration::from_millis(200));
        answer_request(&mut socket, &captures[round as usize], destinations[round as usize]).await;
        requests_sent += 1;
        assert_eq!(usize::from(socket.owned_get_rounds(operation)), round as usize + 1);
        query.response(destinations[round as usize], mutable_response(i64::from(round) + 1, 100));
        round += 1;
        if (round as usize) < usize::from(query.owned_effective_round_cap(&socket)) {
            query.add_candidate(Node::new(
                Id::from([round + 2; 20]),
                destinations[round as usize],
            ));
            assert!(!query.is_done(&socket));
        }
    }
    assert_eq!(
        usize::from(socket.owned_get_rounds(operation)),
        usize::from(query.owned_effective_round_cap(&socket))
    );
    assert!(query.is_done(&socket));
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
        requests_sent,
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

/// (b) A rejected item stores no round and does not stop the walk; (c) a hinted walk
/// with no accepted item runs to the six-round cap with the same stored results as an
/// unhinted walk.
#[tokio::test]
async fn rejected_hint_records_no_round_and_keeps_rounds_and_results() {
    let (hinted_rounds, hinted_requests, hinted_fresh, hinted_stored) =
        walk_with_hint(Some(constant_hint(false)), false).await;
    let (plain_rounds, plain_requests, plain_fresh, plain_stored) = walk_with_hint(None, false).await;
    assert_eq!(hinted_requests, 6);
    assert_eq!(plain_requests, 6);
    assert_eq!(hinted_rounds, plain_rounds);
    assert_eq!(hinted_rounds, 6);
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

/// (a) The first accepted item stored in round 2 ends the walk after round 3: the
/// effective cap is three, no fourth round is admitted, and the stored responses
/// of every walked round (starting with round 1) are preserved.
#[tokio::test]
async fn first_fresh_in_round_2_stops_after_round_3() {
    let (rounds, requests_sent, fresh, stored) = walk_with_hint(Some(seq_hint(2)), false).await;
    assert_eq!(rounds, 3);
    assert_eq!(requests_sent, 3);
    assert_eq!(fresh, Some(2));
    assert_eq!(stored.iter().map(|item| item.0).collect::<Vec<_>>(), vec![1, 2, 3]);
}

/// (d) Maintenance keeps its three-round cap even with a hint targeting its own ID:
/// a first fresh item in round 1 does not lower the present cap of three.
#[tokio::test]
async fn maintenance_keeps_three_rounds_without_an_early_stop() {
    let (rounds, requests_sent, fresh, stored) = walk_with_hint(Some(constant_hint(true)), true).await;
    assert_eq!(rounds, 3);
    assert_eq!(requests_sent, 3);
    assert_eq!(fresh, Some(1));
    assert_eq!(stored.iter().map(|item| item.0).collect::<Vec<_>>(), vec![1, 2, 3]);
}

/// (f) A cleared join restores the full present cap: a hinted walk with a recorded
/// first fresh round holds the reduced cap only while its hint is live; a joiner
/// without a hint clears it (order 1), and a no-hint query stays unhinted even when a
/// hint joins it (order 2). Both GET and PUT join orders are proven at the actor level
/// above.
#[tokio::test]
async fn join_clears_the_hint_and_restores_the_present_cap() {
    let budget = Arc::new(StoreBudget::default());
    let mut socket = owned_socket();
    let from = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4);

    // Order 1: a hinted GET with a stored fresh response, then `join_fresh_hint(None)`
    // drops the hint and restores the present cap of six.
    let mut query = query(&mut socket, &budget);
    query.set_fresh_hint(Some(constant_hint(true)));
    query.response(from, mutable_response(9, 100));
    assert_eq!(query.first_fresh_round(), Some(0));
    assert_eq!(query.owned_effective_round_cap(&socket), 1);
    query.join_fresh_hint(None);
    assert!(!query.fresh_hint_is_present());
    assert_eq!(query.first_fresh_round(), Some(0));
    assert_eq!(query.owned_effective_round_cap(&socket), 6);

    // Order 2: a no-hint query with a stored response, then `join_fresh_hint(Some(&hint))`
    // leaves it unhinted and keeps the present cap of six.
    let mut query = query_for(&mut socket, &budget, Id::from([0_u8; 20]), Id::from([1_u8; 20]));
    query.response(from, mutable_response(9, 100));
    assert!(!query.fresh_hint_is_present());
    let hint = constant_hint(true);
    query.join_fresh_hint(Some(&hint));
    assert!(!query.fresh_hint_is_present());
    assert_eq!(query.first_fresh_round(), None);
    assert_eq!(query.owned_effective_round_cap(&socket), 6);
}

/// (e) The round-3 drain: after the first fresh item (round 2) the walk admits round
/// 3, its request finishes, and with a fourth peer ready no fourth request is sent;
/// the query is done and every stored item is preserved.
#[tokio::test]
async fn round_3_drain_with_a_fourth_peer_sends_no_fourth_request() {
    let budget = Arc::new(StoreBudget::default());
    let mut socket = owned_socket();
    let mut query = query(&mut socket, &budget);
    query.set_fresh_hint(Some(seq_hint(2)));
    let operation = query.operation().expect("owned operation");

    let mut captures = Vec::new();
    for _ in 0..4 {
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

    let base = tokio::time::Instant::now();
    for round in 0..3_u8 {
        if round == 0 {
            query.visit(&mut socket, destinations[0]);
        } else {
            // No jitter: each scheduled round consumes one injected value.
            query.set_owned_next_jitter(0);
            query.add_candidate(Node::new(Id::from([round + 1; 20]), destinations[round as usize]));
            let scheduled = base + Duration::from_secs(round as u64);
            query.visit_closest_at(&mut socket, scheduled);
            query.visit_closest_at(&mut socket, scheduled + Duration::from_millis(200));
        }
        answer_request(&mut socket, &captures[round as usize], destinations[round as usize]).await;
        assert_eq!(usize::from(socket.owned_get_rounds(operation)), round as usize + 1);
        query.response(destinations[round as usize], mutable_response(i64::from(round) + 1, 100));
    }
    assert_eq!(query.first_fresh_round(), Some(2));

    // Fourth peer ready, zero jitter armed: only the effective cap (3) keeps round 4 unsent.
    query.add_candidate(Node::new(Id::from([9_u8; 20]), destinations[3]));
    query.set_owned_next_jitter(0);
    query.visit_closest_at(&mut socket, base + Duration::from_secs(10));
    query.visit_closest_at(&mut socket, base + Duration::from_secs(11));
    assert_eq!(usize::from(socket.owned_get_rounds(operation)), 3);
    let mut scratch = [0_u8; 4096];
    assert!(
        matches!(
            captures[3].try_recv_from(&mut scratch),
            Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock
        ),
        "the fourth peer must receive no fourth request"
    );
    assert!(query.is_done(&socket));
    // One drained batch with every stored item; the actor's completion send is not tested.
    let completion: Vec<i64> = query
        .take_owned_responses()
        .iter()
        .filter_map(|response| match response {
            Response::Mutable(item) => Some(item.seq()),
            _ => None,
        })
        .collect();
    assert_eq!(completion, vec![1, 2, 3]);
    assert!(query.take_owned_responses().is_empty());
}

/// (g) A first fresh item in the last allowed round neither raises nor lowers the
/// cap: fresh in round 5 or in round 6 keeps the six-round cap and the walk runs all
/// six rounds.
#[tokio::test]
async fn first_fresh_in_the_last_rounds_does_not_change_the_cap() {
    let (rounds, requests_sent, fresh, stored) = walk_with_hint(Some(seq_hint(5)), false).await;
    assert_eq!(rounds, 6);
    assert_eq!(requests_sent, 6);
    assert_eq!(fresh, Some(5));
    assert_eq!(stored.iter().map(|item| item.0).collect::<Vec<_>>(), vec![1, 2, 3, 4, 5, 6]);
    let (rounds, requests_sent, fresh, stored) = walk_with_hint(Some(seq_hint(6)), false).await;
    assert_eq!(rounds, 6);
    assert_eq!(requests_sent, 6);
    assert_eq!(fresh, Some(6));
    assert_eq!(stored.iter().map(|item| item.0).collect::<Vec<_>>(), vec![1, 2, 3, 4, 5, 6]);
}
