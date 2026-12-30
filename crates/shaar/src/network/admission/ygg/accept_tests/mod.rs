//! Cancel-safety, accounting and cap tests of the parked Yggdrasil accept
//! mechanism over real iroh endpoints and real local Yggdrasil transports.
//!
//! Every drop/cancel point is chosen from OBSERVABLE state — the endpoint's
//! parked-handshake mirror and the admission pool — never from a sleep, and
//! the same connection is demanded to reach an exact byte exchange after
//! cancellation. Under the pre-change implementation (which consumed the
//! `Incoming` inside its accept future), the first test would hang: the
//! dropped future loses the handshake and the client's connect can never
//! complete.

use shaar_ygg::{YggBridge, YggConfig, YggError, YggTransport};
use tokio::sync::watch;

use super::tests::{dialer, identity, listener};
use super::*;
use crate::network::observe::{SinkHandle, install_sink};
use crate::network::{Allowlist, Limits};

struct Fixture {
    client: YggEndpoint,
    server: YggEndpoint,
    client_pump: YggPump,
    server_pump: YggPump,
    client_bridge: YggBridge,
    server_bridge: YggBridge,
    client_key: iroh_base::PublicKey,
}

/// One real client/server pair over local Yggdrasil transports. `sessions`
/// is the shared admission pool size AND the pending cap parity value.
async fn pair(client_seed: u8, server_seed: u8, sessions: usize) -> Fixture {
    let client_identity = identity(client_seed);
    let server_identity = identity(server_seed);
    let (server_transport, port) = listener(server_seed).await;
    let client_transport = dialer(client_seed, port).await;
    let client_bridge = YggBridge::new(client_transport, [server_identity.public_key_bytes()]);
    let server_bridge = YggBridge::new(server_transport, [client_identity.public_key_bytes()]);
    let client_key = client_identity.transport_key().public();
    let (client, client_pump) = YggEndpoint::bind(
        &client_identity,
        &client_bridge,
        Allowlist::new(&[PeerKey::from_iroh(server_identity.transport_key().public())]).unwrap(),
        Limits::new(sessions).unwrap(),
    )
    .await
    .unwrap();
    let (server, server_pump) = YggEndpoint::bind(
        &server_identity,
        &server_bridge,
        Allowlist::new(&[PeerKey::from_iroh(client_key)]).unwrap(),
        Limits::new(sessions).unwrap(),
    )
    .await
    .unwrap();
    Fixture {
        client,
        server,
        client_pump,
        server_pump,
        client_bridge,
        server_bridge,
        client_key,
    }
}

/// Synchronous read of the parked-handshake mirror's current value.
fn parked_now(parked: &watch::Receiver<usize>) -> usize {
    *parked.borrow()
}

/// Event-driven wait: resolves when the endpoint's parked-handshake mirror
/// reports `wanted`. The endpoint updates the watch on every pending-set
/// mutation, so there is no retry loop and no sleep.
async fn until_parked(parked: &watch::Receiver<usize>, wanted: usize) {
    let mut receiver = parked.clone();
    let _ = receiver.wait_for(|count| *count >= wanted).await;
}

/// Drives the pinned accept future, the dialing client and both carrier
/// pumps in ONE select until the server's parked-handshake mirror reports
/// `wanted`; the mirror is updated by the endpoint on every pending-set
/// mutation, so the wait is event-driven. A resolving accept or dial before
/// the parked state is observable is a driver bug and panics. The connect
/// and accept futures survive the wait.
macro_rules! park_until {
    ($fix:expr, $connect:expr, $accepting:expr, $parked:expr, $wanted:expr) => {
        tokio::select! {
            _ = &mut $connect => {
                panic!("client connect completed before the server parked the attempt");
            }
            _ = until_parked(&$parked, $wanted) => {}
            result = $fix.client_pump.run() => panic!("client writer stopped: {result:?}"),
            result = $fix.server_pump.run() => panic!("server writer stopped: {result:?}"),
            result = &mut $accepting => {
                panic!("accept finished while the attempt should stay parked: {result:?}")
            }
        }
        assert_eq!(parked_now(&$parked), $wanted, "observable parked count");
    };
}

/// (a) Regression: dropping an in-progress accept must keep the SAME
/// handshake in the endpoint, and the next accept must complete that exact
/// connection through an exact byte exchange.
#[tokio::test]
async fn dropped_in_progress_accept_keeps_handshake_for_next_accept() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut fix = pair(0x04, 0x09, 2).await;
        let slots = fix.server.slots_for_tests();
        let parked = fix.server.parked_for_tests();
        let server_id = fix.server.id();

        // The Initial is consumed and the handshake parks mid-flight; the
        // pre-change implementation held the Incoming only inside its accept
        // future, so dropping it here would lose the handshake and the dial.
        // Server Ygg EGRESS GATE: the server pump is deliberately withheld
        // below. `YggPump::run` is the sole owner of the carrier writer task,
        // so with the pump unpolled no datagram — in particular the server's
        // handshake flight — can leave: at the accept drop the attempt is
        // provably INCOMPLETE (an Initial received, nothing answered). The
        // parked watch therefore proves only that the Incoming was consumed
        // and Pending was inserted, nothing more.
        let mut connect = Box::pin(fix.client.connect(server_id));
        let mut accepting = Box::pin(fix.server.accept());
        tokio::select! {
            biased;
            _ = &mut connect => {
                panic!("client connect completed before the server parked the attempt");
            }
            _ = until_parked(&parked, 1) => {}
            result = fix.client_pump.run() => panic!("client writer stopped: {result:?}"),
            result = &mut accepting => {
                panic!("accept finished while the attempt should stay parked: {result:?}")
            }
        }
        assert_eq!(parked_now(&parked), 1, "observable parked count");
        drop(accepting);
        assert_eq!(
            slots.available_permits(),
            2,
            "a parked handshake holds no session slot"
        );

        // The next accept completes the SAME handshake for the SAME connection.
        let (accepted, connected) = tokio::select! {
            pair_result = async { tokio::join!(fix.server.accept(), &mut connect) } => pair_result,
            result = fix.client_pump.run() => panic!("client writer stopped: {result:?}"),
            result = fix.server_pump.run() => panic!("server writer stopped: {result:?}"),
        };
        let accepted = accepted.expect("parked handshake completes on the next accept");
        let connected = connected.expect("client connect completes against the parked accept");
        assert_eq!(accepted.peer_id(), PeerKey::from_iroh(fix.client.id()));
        assert_eq!(connected.peer_id(), PeerKey::from_iroh(fix.server.id()));
        assert_eq!(
            slots.available_permits(),
            1,
            "the completed handshake is charged exactly one slot"
        );

        // Exact byte exchange over the same recovered connection, asserted on
        // BOTH sides: the server verifies what it received and echoes it, and
        // the client verifies the byte-exact echo it reads back. Both carrier
        // pumps are driven concurrently with the exchange, as carrier
        // forwarding depends on them.
        let payload: Vec<u8> = (0..64 * 1024)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let mut exchange = Box::pin(async {
            let (mut send, mut receive) = connected.connection.open_bi().await.unwrap();
            send.write_all(&payload).await.unwrap();
            send.finish().unwrap();
            let (mut echo_send, mut echo_receive) = accepted.connection.accept_bi().await.unwrap();
            let incoming = echo_receive.read_to_end(128 * 1024).await.unwrap();
            assert_eq!(incoming.as_slice(), payload.as_slice());
            echo_send.write_all(&incoming).await.unwrap();
            echo_send.finish().unwrap();
            let echoed = receive.read_to_end(128 * 1024).await.unwrap();
            assert_eq!(echoed.as_slice(), payload.as_slice(), "byte-exact echo");
        });
        // `biased` and the two panicking pump arms make this a one-shot wait:
        // the select stands bare (clippy `never_loop`), and the exchange
        // future is dropped right after it resolved.
        tokio::select! {
            biased;
            result = fix.client_pump.run() => panic!("client writer stopped: {result:?}"),
            result = fix.server_pump.run() => panic!("server writer stopped: {result:?}"),
            () = &mut exchange => {}
        }
        drop(exchange);
        // Release the pinned connect's shared borrow of `fix.client` before
        // the mutable close below.
        drop(connect);

        connected.close();
        accepted.close();
        fix.server.close(&mut fix.server_pump).await.unwrap();
        fix.client.close(&mut fix.client_pump).await.unwrap();
        fix.client_bridge.close().await.unwrap();
        fix.server_bridge.close().await.unwrap();
    })
    .await
    .expect("dropped-accept recovery deadline");
}

/// (b) Pending vs admitted vs failed slot accounting: a parked handshake holds
/// no slot, admission charges exactly one, and a handshake that fails
/// authentication after completion consumes no slot and parks nothing.
#[tokio::test]
async fn pending_admitted_and_failed_attempts_have_exact_slot_accounting() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut fix = pair(0x0F, 0x11, 2).await;
        let slots = fix.server.slots_for_tests();
        let parked = fix.server.parked_for_tests();
        let server_id = fix.server.id();

        // Failed: the handshake completes but the peer was denied at
        // authentication time; no slot is charged and nothing stays parked.
        fix.server.allowlist = Allowlist::default();
        let mut connect = Box::pin(fix.client.connect(server_id));
        let (accepted, connected) = tokio::select! {
            pair_result = async { tokio::join!(fix.server.accept(), &mut connect) } => pair_result,
            result = fix.client_pump.run() => panic!("client writer stopped: {result:?}"),
            result = fix.server_pump.run() => panic!("server writer stopped: {result:?}"),
        };
        assert!(matches!(accepted, Err(NetworkError::AccessDenied)));
        if let Ok(connection) = connected {
            assert!(matches!(
                connection.closed().await,
                NetworkError::AccessDenied
            ));
            connection.close();
        }
        // Release the failed phase's connect borrow before the next attempt.
        drop(connect);
        assert_eq!(parked_now(&parked), 0, "a failed attempt parks nothing");
        assert_eq!(
            slots.available_permits(),
            2,
            "a failed attempt holds no slot"
        );
        // Its place is counted for the key until the closing connection is gone.
        tokio::select! {
            () = async {
                while fix.server.pending.len() > 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            } => {}
            result = fix.client_pump.run() => panic!("client writer stopped: {result:?}"),
            result = fix.server_pump.run() => panic!("server writer stopped: {result:?}"),
        }
        fix.server.allowlist = Allowlist::new(&[PeerKey::from_iroh(fix.client_key)]).unwrap();

        // Pending: observable before completion; the pool stays untouched.
        let mut connect = Box::pin(fix.client.connect(server_id));
        let mut accepting = Box::pin(fix.server.accept());
        park_until!(fix, connect, accepting, parked, 1);
        assert_eq!(slots.available_permits(), 2, "pending holds no slot");
        drop(accepting);

        // Admitted: the same parked handshake completes and is charged once.
        let (accepted, _connected) = tokio::select! {
            pair_result = async { tokio::join!(fix.server.accept(), &mut connect) } => pair_result,
            result = fix.client_pump.run() => panic!("client writer stopped: {result:?}"),
            result = fix.server_pump.run() => panic!("server writer stopped: {result:?}"),
        };
        let accepted = accepted.expect("parked handshake admits");
        // Release the admitted phase's connect borrow before cleanup closes.
        drop(connect);
        assert_eq!(parked_now(&parked), 0);
        assert_eq!(slots.available_permits(), 1, "admission charges one slot");
        accepted.close();
        assert_eq!(
            slots.available_permits(),
            2,
            "the acquired admission permit is released when the admitted session ends"
        );

        fix.server.close(&mut fix.server_pump).await.unwrap();
        fix.client.close(&mut fix.client_pump).await.unwrap();
        fix.client_bridge.close().await.unwrap();
        fix.server_bridge.close().await.unwrap();
    })
    .await
    .expect("accounting deadline");
}

/// (b) Pending cap parity: the Yggdrasil cap equals the configured session
/// limit exactly as on the native endpoint; an incoming beyond the cap is
/// refused while slots are still free, and it never displaces the parked one.
#[tokio::test]
async fn incoming_beyond_the_pending_cap_is_refused_while_slots_remain() {
    tokio::time::timeout(Duration::from_secs(60), async {
        // sessions = 1 means pending_cap = 1 (parity with the native endpoint).
        let mut fix = pair(0x16, 0x27, 1).await;
        let slots = fix.server.slots_for_tests();
        let parked = fix.server.parked_for_tests();
        let server_id = fix.server.id();

        // Explicit test gate: every handshake parked AFTER this installation
        // awaits the gate before its completion is polled. It stays CLOSED
        // through both phases, so A parks (pending mirror 1) and B's dial is
        // refused by the pending cap — the gate, not polling, provides the
        // ordering. The server close below clears the gated pending future;
        // the gate is never released.
        let (gate_tx, gate_rx) = tokio::sync::watch::channel(false);
        fix.server.install_release_gate_for_tests(gate_rx);
        let _ = &gate_tx;

        // Park peer A and freeze it by dropping both accept and dial.
        let mut connect_a = Box::pin(fix.client.connect(server_id));
        let mut accepting = Box::pin(fix.server.accept());
        park_until!(fix, connect_a, accepting, parked, 1);
        drop((accepting, connect_a));
        assert_eq!(slots.available_permits(), 1);

        // A second real dial from the SAME allowed peer arrives while the one
        // parked handshake fills the whole pending cap and no slot is spent:
        // it must be refused, never parked, never displacing the parked one.
        let mut connect_b = Box::pin(fix.client.connect(server_id));
        let mut accepting = Box::pin(fix.server.accept());
        tokio::select! {
            // Refusal is observed on the dialing side: the same dial that a
            // cap-less implementation would admit instead errors out, while
            // the accept future keeps the parked peer parked.
            result = &mut connect_b => {
                // The dial must fail (an error, as in the native cap case): CI
                // showed the refused Initial surfaces as `Deadline`, so the exact
                // transport token is not part of the contract.
                assert!(result.is_err(), "a beyond-cap dial must not connect: {result:?}");
                assert_eq!(
                    parked_now(&parked),
                    1,
                    "the parked peer stays parked"
                );
                assert_eq!(
                    slots.available_permits(),
                    1,
                    "the refusal is a pending-cap refusal, not a slot refusal"
                );
            }
            result = fix.client_pump.run() => panic!("client writer stopped: {result:?}"),
            result = fix.server_pump.run() => panic!("server writer stopped: {result:?}"),
            result = &mut accepting => {
                panic!("parked handshake resolved while the cap refusal was expected: {result:?}")
            }
        }
        drop(accepting);
        // Release the refused dial's shared borrow of `fix.client` before close.
        drop(connect_b);

        fix.server.close(&mut fix.server_pump).await.unwrap();
        fix.client.close(&mut fix.client_pump).await.unwrap();
        fix.client_bridge.close().await.unwrap();
        fix.server_bridge.close().await.unwrap();
    })
    .await
    .expect("pending cap deadline");
}

/// (c) Close while parked: the close drops the pending handshake, and a
/// subsequent accept answers `Closed`.
#[tokio::test]
async fn close_while_parked_drops_the_pending_handshake() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut fix = pair(0x29, 0x2B, 1).await;
        let slots = fix.server.slots_for_tests();
        let parked = fix.server.parked_for_tests();
        let server_id = fix.server.id();

        let mut connect = Box::pin(fix.client.connect(server_id));
        let mut accepting = Box::pin(fix.server.accept());
        park_until!(fix, connect, accepting, parked, 1);
        drop(accepting);
        assert_eq!(parked_now(&parked), 1);
        // A parked Incoming holds no session slot while it waits.
        assert_eq!(slots.available_permits(), 1, "parked holds no slot");

        fix.server
            .close(&mut fix.server_pump)
            .await
            .expect("close completes while a handshake is parked");
        assert_eq!(parked_now(&parked), 0, "close drops parked handshakes");
        // Close releases no leaked slot: the count stays full, and the
        // semaphore is closed for further acquisition.
        assert_eq!(
            slots.available_permits(),
            1,
            "close leaks no slot; the parked attempt never charged one"
        );
        assert!(
            matches!(fix.server.accept().await, Err(NetworkError::Closed)),
            "accept after close answers Closed"
        );
        // The dialing side observes the close. The wire handshake can finish on the
        // client before the server's close arrives (seen on windows: the dial returned
        // a session), so the dial either fails or its session must end; it never
        // stays up. The exact error token is iroh-defined.
        let outcome = tokio::time::timeout(Duration::from_secs(30), async {
            tokio::select! {
                result = &mut connect => result,
                result = fix.client_pump.run() => panic!("client writer stopped: {result:?}"),
            }
        })
        .await
        .expect("the dial observes the server close within the deadline");
        if let Ok(session) = outcome {
            tokio::time::timeout(Duration::from_secs(30), session.closed())
                .await
                .expect("a session that the dial returned ends after the server closed");
        }
        // Release the pinned connect's shared borrow of `fix.client` before
        // the mutable close below.
        drop(connect);

        fix.client.close(&mut fix.client_pump).await.unwrap();
        fix.client_bridge.close().await.unwrap();
        fix.server_bridge.close().await.unwrap();
    })
    .await
    .expect("close-while-parked deadline");
}

fn live_seed(tag: u8) -> [u8; 32] {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"l3aY");
    seed[4] = tag;
    seed
}

async fn live_listener(seed: [u8; 32]) -> (YggTransport, u16) {
    for _ in 0..50 {
        let socket = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a local port reserve");
        let port = socket.local_addr().expect("reserved port").port();
        drop(socket);
        let config = YggConfig {
            seed,
            listen: vec![format!("tcp://127.0.0.1:{port}")],
            peers: Vec::new(),
            allowed_public_keys: Vec::new(),
            group_password: None,
        };
        match YggTransport::start(config).await {
            Ok(transport) => return (transport, port),
            Err(YggError::Start { .. }) => tokio::time::sleep(Duration::from_millis(20)).await,
            Err(error) => panic!("live-key Ygg listener failed: {error}"),
        }
    }
    panic!("no Ygg listener port available");
}

async fn live_dialer(seed: [u8; 32], port: u16) -> YggTransport {
    YggTransport::start(YggConfig {
        seed,
        listen: Vec::new(),
        peers: vec![format!("tcp://127.0.0.1:{port}")],
        allowed_public_keys: Vec::new(),
        group_password: None,
    })
    .await
    .expect("the live-key Ygg dialer starts")
}

/// A parked Yggdrasil handshake whose key is removed before the release gate
/// opens is refused at the endpoint with the typed access denial.
#[tokio::test]
async fn a_parked_yggdrasil_handshake_removed_before_the_endpoint_check_is_refused_there() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let server_identity = Identity::from_seed(live_seed(0x51));
        let client_identity = Identity::from_seed(live_seed(0x52));
        let (server_transport, port) = live_listener(live_seed(0x51)).await;
        let client_transport = live_dialer(live_seed(0x52), port).await;
        let server_bridge = YggBridge::new(server_transport, [client_identity.public_key_bytes()]);
        let client_bridge = YggBridge::new(client_transport, [server_identity.public_key_bytes()]);
        let server_key = PeerKey::from_iroh(server_identity.transport_key().public());
        let client_key = PeerKey::from_iroh(client_identity.transport_key().public());
        let allow = Allowlist::new(&[client_key]).expect("the server allowlist builds");
        let (mut server, mut server_pump) = YggEndpoint::bind(
            &server_identity,
            &server_bridge,
            allow.clone(),
            Limits::new(1).expect("limits build"),
        )
        .await
        .expect("the Ygg server binds");
        let (mut client, mut client_pump) = YggEndpoint::bind(
            &client_identity,
            &client_bridge,
            Allowlist::new(&[server_key]).expect("the client allowlist builds"),
            Limits::new(1).expect("limits build"),
        )
        .await
        .expect("the Ygg client binds");
        let (gate_tx, gate_rx) = watch::channel(false);
        server.install_release_gate_for_tests(gate_rx);
        let parked = server.parked_for_tests();
        let slots = server.slots_for_tests();
        let server_id = server.id();
        let mut connect = Box::pin(client.connect(server_id));
        let mut accepting = Box::pin(server.accept());
        tokio::select! {
            result = &mut connect => panic!("client connect completed before the server parked the attempt: {result:?}"),
            _ = until_parked(&parked, 1) => {}
            result = client_pump.run() => panic!("client writer stopped: {result:?}"),
            result = server_pump.run() => panic!("server writer stopped: {result:?}"),
            result = &mut accepting => panic!("accept finished while the handshake should stay parked: {result:?}"),
        }
        assert_eq!(parked_now(&parked), 1, "the gated handshake stays parked");
        allow.remove(client_key, false)
            .expect("removing a listed key succeeds");
        assert!(
            !allow.contains(&client_key),
            "the live table refuses the removed key"
        );
        gate_tx
            .send(true)
            .expect("the release reaches the parked handshake");
        let (connected, accepted) = tokio::select! {
            result = async { tokio::join!(connect.as_mut(), accepting.as_mut()) } => result,
            result = client_pump.run() => panic!("client writer stopped: {result:?}"),
            result = server_pump.run() => panic!("server writer stopped: {result:?}"),
        };
        assert!(
            matches!(accepted, Err(NetworkError::AccessDenied)),
            "the endpoint refuses the removed key at its own check: {accepted:?}"
        );
        match connected {
            Ok(session) => {
                let closed = tokio::time::timeout(Duration::from_secs(5), session.closed())
                    .await
                    .expect("the peer observes the close in time");
                assert_eq!(
                    closed,
                    NetworkError::AccessDenied,
                    "the peer observes the access-denied close code"
                );
                session.close();
            }
            Err(error) => assert_eq!(
                error,
                NetworkError::AccessDenied,
                "the peer sees the typed access denial"
            ),
        }
        assert_eq!(
            slots.available_permits(),
            1,
            "a refused handshake holds no slot"
        );
        drop(connect);
        drop(accepting);
        let (client_close, server_close) =
            tokio::join!(client.close(&mut client_pump), server.close(&mut server_pump));
        client_close.expect("the Ygg client closes");
        server_close.expect("the Ygg server closes");
        client_bridge.close().await.expect("the client bridge closes");
        server_bridge.close().await.expect("the server bridge closes");
    })
    .await
    .expect("parked Yggdrasil handshake deadline");
}

/// Each inbound attempt prints a parked line before the allowlist check, so
/// the endpoint bounds those lines and counts the rest.
#[tokio::test]
async fn parked_lines_of_repeated_attempts_are_bounded_and_counted() {
    let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = Arc::clone(&lines);
    install_sink(Some(SinkHandle::new(move |line: &str| {
        captured.lock().expect("log lines").push(line.to_owned());
    })));
    let began = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut fix = pair(0x21, 0x22, 1).await;
        let server_id = fix.server.id();
        for _ in 0..10 {
            let (accepted, connected) = tokio::select! {
                both = async {
                    tokio::join!(fix.server.accept(), fix.client.connect(server_id))
                } => both,
                result = fix.client_pump.run() => panic!("client writer stopped: {result:?}"),
                result = fix.server_pump.run() => panic!("server writer stopped: {result:?}"),
            };
            accepted.expect("the attempt is admitted").close();
            connected.expect("the dial completes").close();
        }
        fix.server.close(&mut fix.server_pump).await.unwrap();
        fix.client.close(&mut fix.client_pump).await.unwrap();
        fix.client_bridge.close().await.unwrap();
        fix.server_bridge.close().await.unwrap();
    })
    .await
    .expect("parked line bound deadline");
    install_sink(None);

    let logged = lines.lock().expect("log lines").clone();
    // Holds at any speed: at most 8 per window that could have opened, none lost.
    let windows = began.elapsed().as_secs() / 10 + 1;
    let printed = logged
        .iter()
        .filter(|line| *line == "shaar: ygg accept parked")
        .count() as u64;
    let suppressed: u64 = logged
        .iter()
        .filter_map(|line| line.strip_prefix("shaar: ygg accept parked lines suppressed="))
        .map(|count| count.parse::<u64>().expect("a count"))
        .sum();
    assert!(
        (8..=8 * windows).contains(&printed),
        "the bound: {logged:?}"
    );
    assert_eq!(printed + suppressed, 10, "the rest are counted: {logged:?}");
}

mod fairness;
mod split_flight;
