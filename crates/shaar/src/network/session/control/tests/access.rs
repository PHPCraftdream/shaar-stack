//! Access-state behavior of the control channel: gate closure and unknown or
//! refused keys are access-denied without an accepted event, live mutations
//! close or keep open controls as documented, and the log carries no key.

use std::sync::{Arc, Mutex};

use super::*;
use crate::network::observe::{SinkHandle, install_sink};
use crate::network::{Acceptance, KeyAccess, exchange_on, serve_control};

#[tokio::test(flavor = "multi_thread")]
async fn unknown_refused_and_paused_control_requests_all_get_access_denied() {
    timeout(WAIT, async {
        let allowlist = Allowlist::new(&[key(2), key(3)]).expect("allowlist builds");
        let gate = AdmissionGate::new();
        let mut server = Endpoint::bind(
            &identity(1),
            loopback(),
            allowlist.clone(),
            Limits::new(2).expect("limits build"),
        )
        .await
        .expect("server binds");
        server.attach_control(ControlContext::new(ControlSlots::of(), gate.clone()));
        allowlist
            .set_access(key(3), KeyAccess::Refused)
            .expect("key 3 is refused");
        let server_key = server.id();
        let mut harness = Harness::start(server);
        let address = harness.address;
        let active = bind(2, &[server_key], 1).await;
        let refused = bind(3, &[server_key], 1).await;
        let unknown = bind(4, &[server_key], 1).await;
        let mut asked = tokio::task::JoinSet::new();
        let (answer, ()) = tokio::join!(
            exchange_control(&active, server_key, address, &Request::AskAddress),
            serve_next(&mut harness, &mut asked),
        );
        let own = active.local_addr();
        assert_eq!(
            answer,
            Ok(Answer::Address(own)),
            "the address of the asking socket"
        );
        join_tasks(&mut asked).await;
        let unknown_answer =
            exchange_control(&unknown, server_key, address, &Request::AskAddress).await;
        assert_eq!(
            unknown_answer,
            Err(NetworkError::AccessDenied),
            "unknown AskAddress is still gated"
        );

        let mut tasks = tokio::task::JoinSet::new();
        let (answer, ()) = tokio::join!(
            exchange_control(&active, server_key, address, &Request::AskProof),
            serve_next(&mut harness, &mut tasks),
        );
        assert_eq!(answer, Ok(Answer::NoRotation), "an active peer is served");

        gate.close();
        for (role, client) in [
            ("paused", &active),
            ("refused", &refused),
            ("unknown", &unknown),
        ] {
            let error = exchange_control(client, server_key, address, &Request::AskProof).await;
            assert_eq!(
                error,
                Err(NetworkError::AccessDenied),
                "a {role} peer on a closed gate is access-denied"
            );
        }
        tokio::task::yield_now().await;
        assert!(
            harness.events.try_recv().is_err(),
            "refusals emit no accepted connection"
        );

        join_tasks(&mut tasks).await;
        tokio::join!(active.close(), refused.close(), unknown.close());
        harness.shutdown().await;
    })
    .await
    .expect("access-denied deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn remove_and_refused_close_open_controls_and_active_keeps_one() {
    timeout(WAIT, async {
        let allowlist = Allowlist::new(&[key(2)]).expect("allowlist builds");
        let mut server = Endpoint::bind(
            &identity(1),
            loopback(),
            allowlist.clone(),
            Limits::new(1).expect("limits build"),
        )
        .await
        .expect("server binds");
        server.attach_control(context());
        let server_key = server.id();
        let client_key = key(2);
        let mut harness = Harness::start(server);
        let address = harness.address;
        let client = bind(2, &[server_key], 1).await;

        // (a) A removal with close drains the open control.
        let connection = dial_control(&client, server_key, address).await;
        let control = next_control(&mut harness).await;
        allowlist
            .remove(client_key, true)
            .expect("removal with close");
        assert_closed_with_code(&connection, 1).await;
        drop(control);
        drop(connection);

        // (b) A refusal closes the next open control too.
        allowlist.allow(client_key).expect("the key is re-allowed");
        let connection = dial_control(&client, server_key, address).await;
        let control = next_control(&mut harness).await;
        allowlist
            .set_access(client_key, KeyAccess::Refused)
            .expect("the key is refused");
        assert_closed_with_code(&connection, 1).await;
        drop(control);
        drop(connection);

        // (c) Re-activated: a repeated Active is a no-op and the connection
        // stays open and usable.
        allowlist
            .set_access(client_key, KeyAccess::Active)
            .expect("the key is re-activated");
        let connection = dial_control(&client, server_key, address).await;
        let control = next_control(&mut harness).await;
        allowlist
            .set_access(client_key, KeyAccess::Active)
            .expect("a repeated Active succeeds");
        tokio::task::yield_now().await;
        assert!(
            connection.close_reason().is_none(),
            "a no-op Active keeps the control open"
        );
        let (stop_tx, stop_rx) = watch::channel(false);
        let ((), answer) = tokio::join!(
            serve_control(control, stop_rx),
            exchange_on(&connection, &Request::AskProof),
        );
        assert_eq!(
            answer,
            Ok(Answer::NoRotation),
            "the kept control still serves"
        );
        drop(stop_tx);
        drop(connection);

        // (d) A KeepLive removal leaves the control open; a later closing
        // removal drains it.
        let connection = dial_control(&client, server_key, address).await;
        let control = next_control(&mut harness).await;
        allowlist
            .remove(client_key, false)
            .expect("a KeepLive removal succeeds");
        tokio::task::yield_now().await;
        assert!(
            connection.close_reason().is_none(),
            "a KeepLive removal leaves the control open"
        );
        assert_eq!(
            allowlist.live_control_count(),
            1,
            "a KeepLive removal does not take the control out to close it"
        );
        allowlist
            .remove(client_key, true)
            .expect("the closing removal drains the control");
        assert_closed_with_code(&connection, 1).await;
        drop(control);
        drop(connection);

        client.close().await;
        harness.shutdown().await;
    })
    .await
    .expect("live-mutation deadline");
}

#[tokio::test]
async fn control_log_lines_are_fixed_and_carry_no_key() {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&lines);
    install_sink(Some(SinkHandle::new(move |line: &str| {
        captured.lock().expect("log lines").push(line.to_owned());
    })));

    let client_key = key(2);
    let server_key = key(1);
    let acceptance = Acceptance {
        rotation_id: [0x11; 16],
        new: [0x22; 32],
        signature: [0x33; 64],
    };
    timeout(WAIT, async {
        let gate = AdmissionGate::new();
        let mut server = bind(1, &[client_key], 1).await;
        server.attach_control(ControlContext::new(ControlSlots::of(), gate.clone()));
        let mut harness = Harness::start(server);
        let address = harness.address;
        let client = bind(2, &[server_key], 1).await;

        let request = Request::Accept(acceptance);
        let mut tasks = tokio::task::JoinSet::new();
        let (answer, ()) = tokio::join!(
            exchange_control(&client, server_key, address, &request,),
            serve_next(&mut harness, &mut tasks),
        );
        assert_eq!(answer, Ok(Answer::Stale), "an acceptance is answered stale");

        join_tasks(&mut tasks).await;

        gate.close();
        let error = exchange_control(&client, server_key, address, &Request::AskProof).await;
        assert_eq!(error, Err(NetworkError::AccessDenied));
        install_sink(None);
        client.close().await;
        harness.shutdown().await;
    })
    .await
    .expect("log fixture deadline");
    install_sink(None);

    let logged = lines.lock().expect("log lines").clone();
    assert!(
        logged.iter().any(|line| line == "shaar: control stale"),
        "the stale answer is logged: {logged:?}"
    );
    assert!(
        logged
            .iter()
            .any(|line| line == "shaar: control refused (gate)"),
        "the gate refusal is logged: {logged:?}"
    );
    let client_hex = client_key.to_string();
    let client_peer = client_key.peer_id().to_string();
    let server_hex = server_key.to_string();
    for line in &logged {
        assert!(!line.contains(&client_hex), "client key leaked: {line}");
        assert!(
            !line.contains(&client_peer),
            "client peer id leaked: {line}"
        );
        assert!(!line.contains(&server_hex), "server key leaked: {line}");
    }
    assert_eq!(format!("{acceptance:?}"), "Acceptance(..)");
    assert_eq!(format!("{:?}", Request::Accept(acceptance)), "Accept(..)");
    assert_eq!(format!("{:?}", Request::AskProof), "AskProof");
    assert_eq!(format!("{:?}", Answer::Proof([0_u8; 192])), "Proof(..)");
}

#[tokio::test]
async fn repeated_control_refusals_are_bounded_and_counted() {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&lines);
    install_sink(Some(SinkHandle::new(move |line: &str| {
        captured.lock().expect("log lines").push(line.to_owned());
    })));

    let server_key = key(1);
    let began = std::time::Instant::now();
    timeout(WAIT, async {
        let gate = AdmissionGate::new();
        gate.close();
        let context = ControlContext::new(ControlSlots::of(), gate);
        // A refused caller keeps a pending place while its connection closes: ten in a row stay
        // below the half of 32 from which one source has a share only.
        let mut server = bind(1, &[key(2)], 32).await;
        server.attach_control(context.clone());
        let harness = Harness::start(server);
        let client = bind(2, &[server_key], 1).await;
        for _ in 0..10 {
            let answer =
                exchange_control(&client, server_key, harness.address, &Request::AskProof).await;
            assert_eq!(answer, Err(NetworkError::AccessDenied));
        }
        client.close().await;
        harness.shutdown().await;
        context.flush_refusals();
    })
    .await
    .expect("bounded refusal deadline");
    install_sink(None);

    let logged = lines.lock().expect("log lines").clone();
    // Holds at any speed: at most 8 per window that could have opened, none lost.
    let windows = began.elapsed().as_secs() / 10 + 1;
    let printed = logged
        .iter()
        .filter(|line| *line == "shaar: control refused (gate)")
        .count() as u64;
    let suppressed: u64 = logged
        .iter()
        .filter_map(|line| line.strip_prefix("shaar: control refusal lines suppressed="))
        .map(|count| count.parse::<u64>().expect("a count"))
        .sum();
    assert!(
        (8..=8 * windows).contains(&printed),
        "the bound: {logged:?}"
    );
    assert_eq!(printed + suppressed, 10, "the rest are counted: {logged:?}");
}
