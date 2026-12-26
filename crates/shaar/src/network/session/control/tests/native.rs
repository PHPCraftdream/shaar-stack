//! Native-endpoint behavior of the control channel: slot isolation against
//! the data pool, pool saturation in both directions, the read bound, and
//! the stop-driven serve-task lifecycle.

use super::*;
use crate::network::Acceptance;

#[tokio::test(flavor = "multi_thread")]
async fn control_answers_both_requests_without_using_a_session_slot() {
    timeout(WAIT, async {
        let mut server = bind(1, &[key(2)], 1).await;
        server.attach_control(context());
        let server_key = server.id();
        let mut harness = Harness::start(server);
        let address = harness.address;
        let client = bind(2, &[server_key], 1).await;
        let mut tasks = tokio::task::JoinSet::new();

        let (answer, ()) = tokio::join!(
            exchange_control(&client, server_key, address, &Request::AskProof),
            serve_next(&mut harness, &mut tasks),
        );
        assert_eq!(answer, Ok(Answer::NoRotation));
        assert_eq!(
            harness.slots.available_permits(),
            1,
            "a proof ask consumes no session slot"
        );
        join_tasks(&mut tasks).await;

        let acceptance = Acceptance {
            rotation_id: [0x11; 16],
            new: [0x22; 32],
            signature: [0x33; 64],
        };
        let request = Request::Accept(acceptance);
        let (answer, ()) = tokio::join!(
            exchange_control(&client, server_key, address, &request),
            serve_next(&mut harness, &mut tasks),
        );
        assert_eq!(answer, Ok(Answer::Stale));
        assert_eq!(
            harness.slots.available_permits(),
            1,
            "an acceptance consumes no session slot"
        );

        let (accepted, session) = tokio::join!(
            next_accepted(&mut harness),
            client.connect(server_key, address),
        );
        let session = session.expect("the data session connects");
        let Accepted::Data(server_session) = accepted else {
            panic!("expected a data session");
        };
        assert_eq!(
            harness.slots.available_permits(),
            0,
            "the data session takes the only slot"
        );

        drop(server_session);
        drop(session);
        join_tasks(&mut tasks).await;
        client.close().await;
        harness.shutdown().await;
    })
    .await
    .expect("control answers and slot isolation deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn full_data_pool_still_serves_control() {
    timeout(WAIT, async {
        let mut server = bind(1, &[key(2), key(3)], 1).await;
        server.attach_control(context());
        let server_key = server.id();
        let mut harness = Harness::start(server);
        let address = harness.address;
        let client_a = bind(2, &[server_key], 1).await;
        let client_b = bind(3, &[server_key], 1).await;

        let (accepted, session) = tokio::join!(
            next_accepted(&mut harness),
            client_a.connect(server_key, address),
        );
        let session = session.expect("client A connects");
        let Accepted::Data(server_session) = accepted else {
            panic!("expected a data session");
        };
        assert_eq!(
            harness.slots.available_permits(),
            0,
            "the data pool is full"
        );

        let mut tasks = tokio::task::JoinSet::new();
        let (answer, ()) = tokio::join!(
            exchange_control(&client_b, server_key, address, &Request::AskProof),
            serve_next(&mut harness, &mut tasks),
        );
        assert_eq!(answer, Ok(Answer::NoRotation));
        assert_eq!(
            harness.slots.available_permits(),
            0,
            "control consumed no data slot"
        );

        drop(server_session);
        drop(session);
        join_tasks(&mut tasks).await;
        tokio::join!(client_a.close(), client_b.close());
        harness.shutdown().await;
    })
    .await
    .expect("full data pool deadline");
}

/// A full Server refuses a data client inside the handshake. A handshake that completed
/// first would look like a session that was lost, and the client would dial again at once.
#[tokio::test]
async fn full_data_pool_refuses_data_before_the_client_has_a_session() {
    timeout(WAIT, async {
        let mut server = bind(1, &[key(2), key(3)], 1).await;
        server.attach_control(context());
        let (server_key, address) = (server.id(), server.local_addr());
        let client_a = bind(2, &[server_key], 1).await;
        let client_b = bind(3, &[server_key], 1).await;
        let (held, accepted) =
            tokio::join!(client_a.connect(server_key, address), server.accept_any());
        let held = held.expect("client A connects");
        let accepted = accepted.expect("client A is admitted");
        for _ in 0..3 {
            let (refused, outcome) =
                tokio::join!(client_b.connect(server_key, address), server.accept_any());
            assert!(
                matches!(refused, Err(NetworkError::Connect { .. })),
                "the client never gets a session"
            );
            assert!(matches!(outcome, Err(NetworkError::Capacity)));
            // The refused attempt keeps the only place until the engine lets it go.
            assert_eq!(server.parked_places(), 1, "the place is still held");
            while server.parked_places() > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }
        drop((held, accepted));
        tokio::join!(client_a.close(), client_b.close(), server.close());
    })
    .await
    .expect("full data pool refusal deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn full_control_pool_still_serves_data_and_refuses_fifth_and_duplicate() {
    timeout(WAIT, async {
        let mut server = bind(1, &[key(2), key(3), key(4), key(5), key(6)], 4).await;
        server.attach_control(context());
        let server_key = server.id();
        let mut harness = Harness::start(server);
        let address = harness.address;
        assert_eq!(
            harness.slots.available_permits(),
            4,
            "the fresh data pool has four permits"
        );
        let mut clients = Vec::new();
        for seed in 2..7_u8 {
            clients.push(bind(seed, &[server_key], 2).await);
        }

        // Hold the whole control pool with unserved connections: no serve
        // task, so every slot permit stays taken.
        let mut dials = Vec::new();
        let mut controls = Vec::new();
        for client in &clients[..4] {
            dials.push(dial_control(client, server_key, address).await);
            controls.push(next_control(&mut harness).await);
        }
        let error = exchange_control(&clients[4], server_key, address, &Request::AskProof).await;
        let err = error.expect_err("the fifth contact is refused");
        assert!(
            is_protocol_refusal(&err),
            "the fifth contact is refused with a protocol code: {err:?}"
        );
        let error = exchange_control(&clients[0], server_key, address, &Request::AskProof).await;
        let err = error.expect_err("a duplicate contact is refused");
        assert!(
            is_protocol_refusal(&err),
            "a duplicate contact is refused with a protocol code: {err:?}"
        );

        let (accepted, session) = tokio::join!(
            next_accepted(&mut harness),
            clients[0].connect(server_key, address),
        );
        let session = session.expect("data is still admitted while controls are held");
        let Accepted::Data(server_session) = accepted else {
            panic!("expected a data session");
        };
        assert_eq!(
            harness.slots.available_permits(),
            3,
            "the data session took one slot and no control took any"
        );

        drop(session);
        drop(server_session);
        drop(controls);
        drop(dials);
        for client in clients {
            client.close().await;
        }
        harness.shutdown().await;
    })
    .await
    .expect("full control pool deadline");
}

/// One control connection per contact while slots are free; a contact that comes back after
/// its connection closed is admitted, though the old one is not reaped yet.
#[tokio::test(flavor = "multi_thread")]
async fn a_contact_holds_one_control_connection_and_may_return() {
    timeout(WAIT, async {
        let mut server = bind(1, &[key(2), key(3)], 1).await;
        server.attach_control(context());
        let server_key = server.id();
        let mut harness = Harness::start(server);
        let address = harness.address;
        let client = bind(2, &[server_key], 1).await;
        let other = bind(3, &[server_key], 1).await;

        let first = dial_control(&client, server_key, address).await;
        let held = next_control(&mut harness).await;
        let second = exchange_control(&client, server_key, address, &Request::AskProof).await;
        let error = second.expect_err("a second connection of the contact is refused");
        assert!(is_protocol_refusal(&error), "{error:?}");

        let beside = dial_control(&other, server_key, address).await;
        let held_beside = next_control(&mut harness).await;

        first.close(VarInt::from_u32(0), b"");
        held.connection.closed().await;
        let again = dial_control(&client, server_key, address).await;
        let held_again = next_control(&mut harness).await;

        drop((held, held_beside, held_again));
        drop((first, beside, again));
        tokio::join!(client.close(), other.close());
        harness.shutdown().await;
    })
    .await
    .expect("one control per contact deadline");
}

#[tokio::test(start_paused = true)]
async fn slow_reader_is_cut_at_the_read_bound() {
    let mut stalled = Stalled {
        prefix: [0, 4],
        read_prefix: false,
    };
    let mut read = Box::pin(super::super::read_request_bounded(&mut stalled));
    tokio::select! {
        result = &mut read => {
            assert!(
                matches!(result, Err(super::super::ReadFailure::Bound)),
                "a silent reader is cut by the bound, not another failure"
            );
        }
        () = tokio::time::sleep(super::super::READ_BOUND + Duration::from_secs(1)) => {
            panic!("the read bound was not enforced");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn spawned_control_task_joins_and_stop_closes_the_connection() {
    timeout(WAIT, async {
        let mut server = bind(1, &[key(2)], 1).await;
        server.attach_control(context());
        let server_key = server.id();
        let mut harness = Harness::start(server);
        let address = harness.address;
        let client = bind(2, &[server_key], 1).await;

        let connection = dial_control(&client, server_key, address).await;
        let mut tasks = tokio::task::JoinSet::new();
        let (stop_tx, stop_rx) = watch::channel(false);
        spawn_control(&mut tasks, next_control(&mut harness).await, stop_rx);
        tokio::task::yield_now().await;
        assert!(
            connection.close_reason().is_none(),
            "the served connection stays open before the stop"
        );
        let _ = stop_tx.send(true);
        let outcome = timeout(WAIT, tasks.join_next())
            .await
            .expect("the serve task joins in time");
        assert!(
            matches!(outcome, Some(Ok(()))),
            "the serve task joins cleanly"
        );
        let reason = timeout(WAIT, connection.closed())
            .await
            .expect("the connection close arrives in time");
        let ConnectionError::ApplicationClosed(close) = reason else {
            panic!("expected an application close: {reason:?}");
        };
        assert_eq!(
            close.error_code,
            VarInt::from_u32(0),
            "a stop is a clean close"
        );

        drop(stop_tx);
        drop(connection);
        client.close().await;
        harness.shutdown().await;
    })
    .await
    .expect("serve-task stop deadline");
}

/// A Server runs for months: finished exchanges must not stay in its task set.
#[tokio::test]
async fn finished_tasks_leave_the_set_when_the_next_one_starts() {
    timeout(WAIT, async {
        let mut server = bind(1, &[key(2)], 1).await;
        server.attach_control(context());
        let server_key = server.id();
        let mut harness = Harness::start(server);
        let address = harness.address;
        let client = bind(2, &[server_key], 1).await;
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..100 {
            tasks.spawn(async {});
        }
        // One thread: every task queued before this one runs first.
        tokio::task::yield_now().await;
        let (answer, ()) = tokio::join!(
            exchange_control(&client, server_key, address, &Request::AskProof),
            serve_next(&mut harness, &mut tasks),
        );
        assert_eq!(answer, Ok(Answer::NoRotation));
        assert_eq!(tasks.len(), 1, "only the task of this exchange is left");
        join_tasks(&mut tasks).await;
        client.close().await;
        harness.shutdown().await;
    })
    .await
    .expect("task set deadline");
}

/// One data session is allowed, so sessions alone would leave two transport connections.
/// Four held control connections and one session fit at the same time.
#[tokio::test(flavor = "multi_thread")]
async fn held_controls_leave_the_connections_of_a_small_server_to_data() {
    timeout(WAIT, async {
        let mut server = bind(1, &[key(2), key(3), key(4), key(5), key(6)], 1).await;
        server.attach_control(context());
        let server_key = server.id();
        let mut harness = Harness::start(server);
        let address = harness.address;
        let mut held = Vec::new();
        for seed in 2..6_u8 {
            let client = bind(seed, &[server_key], 1).await;
            let connection = dial_control(&client, server_key, address).await;
            held.push((next_control(&mut harness).await, connection, client));
        }
        let client = bind(6, &[server_key], 1).await;
        let (session, accepted) = tokio::join!(
            client.connect(server_key, address),
            next_accepted(&mut harness),
        );
        let session = session.expect("the session connects beside four controls");
        assert!(matches!(accepted, Accepted::Data(_)));
        drop((session, accepted));
        client.close().await;
        for (control, connection, client) in held {
            drop((control, connection));
            client.close().await;
        }
        harness.shutdown().await;
    })
    .await
    .expect("small server deadline");
}
