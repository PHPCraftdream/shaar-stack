use std::sync::Mutex;

use super::*;
use crate::network::{Allowlist, Endpoint, Limits, NetworkError};

#[tokio::test]
async fn a_fixed_target_echoes_the_exact_bytes() {
    let (target, accepted) = echo_target().await;
    let server = server_builder()
        .forward_to(target)
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let client = client_of(2, &server).await.unwrap();
    let payload: Vec<u8> = (0..=255u8).cycle().take(300_000).collect();
    assert_eq!(exchange(&client, &payload).await, payload);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    client.shutdown().await.unwrap();
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_key_outside_the_allowlist_reaches_neither_the_handler_nor_the_target() {
    use crate::startup::facade::tests::Flake959Guard;

    let mut flake = Flake959Guard::new("setup", || "direct allowlist denial".into());
    let calls = Arc::new(AtomicUsize::new(0));
    let (target, accepted) = echo_target().await;
    let handled = server_builder()
        .handler(pong_handler(Arc::clone(&calls)))
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let forwarded = server_builder()
        .forward_to(target)
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    flake.mark("outsider denials");

    // Each denied attempt must surface the typed admission error, either at
    // start or at the first stream open. No generic transport failure counts.
    for server in [&handled, &forwarded] {
        let client = match Box::pin(client_of(3, server)).await {
            Err(error) => {
                assert!(matches!(error, SdkError::AccessDenied), "{error}");
                assert_eq!(calls.load(Ordering::SeqCst), 0);
                assert_eq!(accepted.load(Ordering::SeqCst), 0);
                continue;
            }
            Ok(client) => client,
        };
        let error = match timeout(WAIT, Box::pin(client.connect())).await {
            Err(_) => panic!("denied connect resolves in time"),
            Ok(Err(error)) => error,
            Ok(Ok(_stream)) => panic!("an outsider must not get a stream"),
        };
        assert!(matches!(error, SdkError::AccessDenied), "{error}");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(accepted.load(Ordering::SeqCst), 0);
        let ended = timeout(WAIT, client.shutdown()).await.expect("in time");
        assert!(
            matches!(ended, Ok(()) | Err(SdkError::AccessDenied)),
            "{ended:?}"
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
    flake.mark("allowed exchanges");

    // Both existing Servers remain usable by their allowlisted client.
    let client = client_of(2, &handled).await.unwrap();
    assert_eq!(
        exchange(&client, b"ping").await,
        format!("pong:ping:{}", key(2)).into_bytes()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
    client.shutdown().await.unwrap();

    let client = client_of(2, &forwarded).await.unwrap();
    assert_eq!(exchange(&client, b"ok").await, b"ok");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    client.shutdown().await.unwrap();
    handled.shutdown().await.unwrap();
    forwarded.shutdown().await.unwrap();
}

/// Asserts that a start failure is the config validation error for `target`.
fn assert_target_validation(error: SdkError, kind: ValidationKind) {
    match error {
        SdkError::Config(ConfigError::Validation { field, kind: got }) => {
            assert_eq!(field, "target");
            assert_eq!(got, kind);
        }
        other => panic!("expected a target validation error, got {other:?}"),
    }
}

#[tokio::test]
async fn a_target_replacement_serves_only_the_new_target() {
    let (original, original_accepted) = reply_target(b"reply from target A").await;
    let (replacement, replacement_accepted) = reply_target(b"reply from target B").await;
    let server = timeout(
        WAIT,
        server_builder()
            .forward_to(original)
            .build()
            .unwrap()
            .with_service(Service::Target(replacement))
            .start(),
    )
    .await
    .expect("replacement Server starts in time")
    .unwrap();
    let client = timeout(WAIT, client_of(2, &server))
        .await
        .expect("client starts in time")
        .unwrap();
    assert_eq!(exchange(&client, b"request").await, b"reply from target B");
    assert_eq!(replacement_accepted.load(Ordering::SeqCst), 1);
    assert_eq!(original_accepted.load(Ordering::SeqCst), 0);
    timeout(WAIT, client.shutdown())
        .await
        .expect("client shuts down in time")
        .unwrap();
    timeout(WAIT, server.shutdown())
        .await
        .expect("server shuts down in time")
        .unwrap();
}

#[tokio::test]
async fn an_invalid_target_replacement_fails_the_start_with_the_config_rules() {
    let (original, _) = reply_target(b"reply from target A").await;
    let cases = [
        ("192.0.2.1:80".parse().unwrap(), ValidationKind::NotLoopback),
        (loopback(), ValidationKind::InvalidPort),
    ];
    for (target, kind) in cases {
        let error = timeout(
            WAIT,
            server_builder()
                .forward_to(original)
                .build()
                .unwrap()
                .with_service(Service::Target(target))
                .start(),
        )
        .await
        .expect("an invalid replacement start resolves in time")
        .expect_err("an invalid replacement target must fail the start");
        assert_target_validation(error, kind);
    }
}

#[tokio::test]
async fn a_handler_replacement_still_serves_admitted_clients() {
    let (target, accepted) = reply_target(b"reply from target A").await;
    let calls = Arc::new(AtomicUsize::new(0));
    let server = timeout(
        WAIT,
        server_builder()
            .forward_to(target)
            .build()
            .unwrap()
            .with_service(Service::Handler(Arc::new(pong_handler(Arc::clone(&calls)))))
            .start(),
    )
    .await
    .expect("handler replacement Server starts in time")
    .unwrap();
    let client = timeout(WAIT, client_of(2, &server))
        .await
        .expect("client starts in time")
        .unwrap();
    assert_eq!(
        exchange(&client, b"ping").await,
        format!("pong:ping:{}", key(2)).into_bytes()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
    timeout(WAIT, client.shutdown())
        .await
        .expect("client shuts down in time")
        .unwrap();
    timeout(WAIT, server.shutdown())
        .await
        .expect("server shuts down in time")
        .unwrap();
}

/// Turns red if the direct accept loop (`facade/server/mod.rs`) prints refusals outside
/// its bound of 8 lines per 10 s, or loses the count of the suppressed ones at close.
#[tokio::test]
async fn the_direct_loop_bounds_the_lines_of_refused_dials() {
    // More than the bound prints, fewer than half of the pending places: from there on one source
    // has a share only, which its refused connections hold until they are gone.
    const DIALS: u64 = 12;
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&lines);
    let server = server_builder()
        .handler(pong_handler(Arc::new(AtomicUsize::new(0))))
        .log_sink(move |line: &str| sink.lock().unwrap().push(line.to_owned()))
        .build()
        .unwrap();
    let server = timeout(WAIT, server.start()).await.unwrap().unwrap();
    let address = server.local_addr().unwrap();
    // Client seed 3 is not allowlisted. 32 slots hold every dial even before any drains.
    let outsider = Endpoint::bind(
        &identity(3),
        loopback(),
        Allowlist::new(&[server.key()]).unwrap(),
        Limits::new(32).unwrap(),
    )
    .await
    .unwrap();
    let started = tokio::time::Instant::now();
    for _ in 0..DIALS {
        // A typed denial proves the loop's side answered this attempt.
        let denial = timeout(WAIT, async {
            match outsider.connect(server.key(), address).await {
                Ok(session) => session.closed().await,
                Err(error) => error,
            }
        })
        .await
        .expect("the dial is answered");
        assert_eq!(denial, NetworkError::AccessDenied);
    }
    timeout(WAIT, server.shutdown()).await.unwrap().unwrap();
    let windows = 1 + started.elapsed().as_secs() / 10;
    outsider.close().await;
    let lines = lines.lock().unwrap().clone();
    let printed = lines
        .iter()
        .filter(|line| *line == "shaar: rejected/failed session: peer is not allowed")
        .count() as u64;
    let suppressed: u64 = lines
        .iter()
        .filter_map(|line| line.strip_prefix("shaar: refused-session lines suppressed="))
        .map(|count| count.parse::<u64>().unwrap())
        .sum();
    assert!((1..=8 * windows).contains(&printed), "{lines:?}");
    assert_eq!(printed + suppressed, DIALS, "{lines:?}");
}

/// Turns red if the direct accept loop loses the route and session lines of the command-line
/// Server, reports an end only at its next accept, or gives a refused dial a route line.
#[tokio::test]
async fn the_direct_loop_reports_the_route_and_end_of_admitted_sessions_only() {
    const ROUTE: &str = "shaar-server: route path=native";
    const ENDED: &str = "shaar-server: session path=native result=";
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&lines);
    let server = server_builder()
        .handler(pong_handler(Arc::new(AtomicUsize::new(0))))
        .log_sink(move |line: &str| sink.lock().unwrap().push(line.to_owned()))
        .build()
        .unwrap();
    let server = timeout(WAIT, server.start()).await.unwrap().unwrap();
    let count = |prefix: &str| {
        let lines = lines.lock().unwrap();
        lines.iter().filter(|line| line.starts_with(prefix)).count()
    };

    // A refused dial: its bounded line, no route and no session line.
    let outsider = Endpoint::bind(
        &identity(3),
        loopback(),
        Allowlist::new(&[server.key()]).unwrap(),
        Limits::new(1).unwrap(),
    )
    .await
    .unwrap();
    let denial = timeout(WAIT, async {
        let address = server.local_addr().unwrap();
        match outsider.connect(server.key(), address).await {
            Ok(session) => session.closed().await,
            Err(error) => error,
        }
    })
    .await
    .expect("the dial is answered");
    assert_eq!(denial, NetworkError::AccessDenied);
    outsider.close().await;

    let client = client_of(2, &server).await.unwrap();
    exchange(&client, b"one").await;
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
    // The end is reported while the Server is idle, not at its next event.
    timeout(WAIT, async {
        while count(ENDED) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the session line arrives");
    assert_eq!(count(ROUTE), 1);
    assert_eq!(count(&format!("{ENDED}ok bytes_in=")), 1);
    assert_eq!(
        count("shaar: rejected/failed session: peer is not allowed"),
        1
    );

    // A session still open at the stop is reported by the drain.
    let client = client_of(2, &server).await.unwrap();
    exchange(&client, b"two").await;
    timeout(WAIT, server.shutdown()).await.unwrap().unwrap();
    assert_eq!(count(ROUTE), 2, "{:?}", lines.lock().unwrap());
    assert_eq!(count(ENDED), 2, "{:?}", lines.lock().unwrap());
    drop(client);
}

/// Turns red if the attempts of the settings do not reach the dial of a started Client.
#[tokio::test]
async fn a_silent_address_is_dialed_as_often_as_the_settings_say() {
    use super::{attempts_at, quick_settings};
    let _flake = crate::startup::facade::tests::Flake959Guard::new("dials", || "silent".into());
    for expected in [1, 2] {
        let silent = tokio::net::UdpSocket::bind(super::loopback())
            .await
            .unwrap();
        let client = crate::Client::builder(super::fresh_identity(), super::key(9))
            .server_address(silent.local_addr().unwrap())
            .connection(quick_settings().with_max_attempts(expected as u64))
            .build()
            .unwrap();
        let started = timeout(WAIT, attempts_at(&silent, client.start()));
        let (started, attempts) = started.await.expect("the start ends in time");
        let error = started.expect_err("nobody answers");
        let deadline = matches!(
            error,
            SdkError::Network(crate::network::NetworkError::Deadline)
        );
        assert!(deadline, "{error}");
        assert_eq!(attempts, expected);
    }
}
