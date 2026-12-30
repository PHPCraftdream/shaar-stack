#![forbid(unsafe_code)]

use super::*;
use crate::ConnectionSettings;

fn identity(seed: u8) -> Identity {
    Identity::from_seed([seed; 32])
}

fn key(seed: u8) -> PeerKey {
    PeerKey::from_bytes(identity(seed).public_key_bytes()).expect("public fixture key")
}

const SAMPLE: Duration = Duration::from_millis(50);
/// Longer than the answers of one check take, shorter than any pause between two.
const ROUND_GAP: Duration = Duration::from_millis(500);

async fn measured_pair(
    server_seed: u8,
    client_seed: u8,
    server_settings: ConnectionSettings,
    client_settings: ConnectionSettings,
) -> (u64, bool) {
    let server_identity = identity(server_seed);
    let client_identity = identity(client_seed);
    let mut server = Endpoint::bind_with_settings(
        &server_identity,
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
        Allowlist::new(&[key(client_seed)]).unwrap(),
        Limits::new(1).unwrap(),
        server_settings,
    )
    .await
    .expect("bind server");
    let client = Endpoint::bind_with_settings(
        &client_identity,
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
        Allowlist::default(),
        Limits::new(1).unwrap(),
        client_settings,
    )
    .await
    .expect("bind client");
    let address = server.local_addr();
    let (accepted, connected) =
        tokio::join!(server.accept(), client.connect(key(server_seed), address),);
    let accepted = accepted.expect("accept native session");
    let connected = connected.expect("connect native session");
    let server_connection = accepted.close_handle();
    let client_connection = connected.close_handle();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let sent = || {
        let (server, client) = (server_connection.stats(), client_connection.stats());
        (server.udp_tx.datagrams, client.udp_tx.datagrams)
    };
    let (server_before, client_before) = sent();
    let interval = Duration::from_secs(13);
    // A round is what both ends send around one check. Its number of datagrams is a matter of
    // chance: an answer rides in a check of its own side when both ends check at once.
    let began = tokio::time::Instant::now();
    let (mut rounds, mut last, mut quiet_since) = (0u64, (server_before, client_before), began);
    while began.elapsed() < interval {
        tokio::time::sleep(SAMPLE).await;
        let now = sent();
        if now != last {
            if quiet_since.elapsed() >= ROUND_GAP {
                rounds += 1;
            }
            (last, quiet_since) = (now, tokio::time::Instant::now());
        }
    }
    let (server_tx, client_tx) = (last.0 - server_before, last.1 - client_before);
    let combined = server_tx + client_tx;
    let open =
        server_connection.close_reason().is_none() && client_connection.close_reason().is_none();
    eprintln!(
        "idle-datagrams interval={interval:?} server_tx={server_tx} client_tx={client_tx} combined={combined} rounds={rounds} open={open}"
    );
    drop((accepted, connected, server_connection, client_connection));
    tokio::join!(server.close(), client.close());
    (rounds, open)
}

#[tokio::test]
async fn public_bind_reports_invalid_connection_setting() {
    let settings = ConnectionSettings {
        check_interval_ms: 0,
        ..ConnectionSettings::default()
    };
    let error = match Endpoint::bind_with_settings(
        &identity(73),
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
        Allowlist::default(),
        Limits::new(1).unwrap(),
        settings,
    )
    .await
    {
        Ok(_) => panic!("invalid timing setting must be rejected"),
        Err(error) => error,
    };
    assert_eq!(
        error,
        NetworkError::InvalidConnectionSetting {
            field: "check_interval_ms"
        }
    );
    assert!(error.to_string().contains("check_interval_ms"));
}

#[tokio::test(flavor = "multi_thread")]
async fn live_idle_datagrams_fall_only_when_both_ends_opt_in() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let default = ConnectionSettings::default();
        let slow = ConnectionSettings {
            check_interval_ms: 5_000,
            path_idle_ms: 10_500,
            idle_ms: 11_000,
            slow_failover: true,
            ..default
        };
        let economical = ConnectionSettings::economical();
        let (baseline_result, both_slow_result, mixed_result, economical_result) = tokio::join!(
            measured_pair(67, 68, default, default),
            measured_pair(69, 70, slow, slow),
            measured_pair(71, 72, slow, default),
            measured_pair(74, 75, economical, economical),
        );
        let (baseline, baseline_open) = baseline_result;
        let (both_slow, both_open) = both_slow_result;
        let (mixed, mixed_open) = mixed_result;
        assert!(baseline_open && both_open, "default and both-slow pairs must stay open");
        assert!(mixed_open, "mixed slow/default pair must stay connected");
        assert!(baseline > 0, "default pair made no idle checks");
        assert!(
            both_slow.saturating_mul(100) <= baseline.saturating_mul(60),
            "both-slow checks must fall by at least 40%: default={baseline}, slow={both_slow}"
        );
        // 40% fewer checks by the interval; the ends of a short window cost some of it.
        let (thrifty, thrifty_open) = economical_result;
        assert!(thrifty_open, "the economical pair must stay open");
        assert!(
            thrifty.saturating_mul(100) <= baseline.saturating_mul(75),
            "the economical pair must check at least 25% less: default={baseline}, economical={thrifty}"
        );
        eprintln!(
            "idle-rounds result economical={thrifty} default={baseline} both_slow={both_slow} mixed={mixed}; all connections remained open"
        );
    })
    .await
    .expect("live idle datagram measurement deadline");
}
