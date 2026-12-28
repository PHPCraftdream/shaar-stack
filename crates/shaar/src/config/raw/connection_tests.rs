use super::*;

#[test]
fn wrong_numeric_types_are_reported_with_the_connection_field() {
    let base = network_text(MAINLINE_DEFAULT, &signaling_with_relay(None), YGG_TWO_PEERS);
    for (field, text) in [
        ("connection.check_interval_ms", "false"),
        ("connection.path_idle_ms", "[]"),
        ("connection.idle_ms", "{}"),
        ("connection.loss_grace_ms", "\"many\""),
        ("connection.retry_base_ms", "false"),
        ("connection.retry_cap_ms", "[]"),
        ("connection.maintenance_cap_ms", "{}"),
        ("connection.max_attempts", "\"many\""),
    ] {
        let key = field.strip_prefix("connection.").unwrap();
        let input = format!("connection: {{\n    {key}: {text}\n}}\n{base}");
        let error = ServerConfig::from_text(&input, &ServerOverrides::default()).unwrap_err();
        assert!(matches!(error, ConfigError::Validation { field: actual, .. } if actual == field));
    }
}

#[test]
fn wrong_slow_failover_types_are_reported_by_name() {
    let base = network_text(MAINLINE_DEFAULT, &signaling_with_relay(None), YGG_TWO_PEERS);
    for value in ["7", "\"true\"", "[]", "{}"] {
        let input = format!("connection: {{\n    slow_failover: {value}\n}}\n{base}");
        let error = ServerConfig::from_text(&input, &ServerOverrides::default()).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Validation {
                field: "connection.slow_failover",
                kind: ValidationKind::InvalidBoolean,
            }
        ));
    }
}

#[test]
fn absent_slow_failover_keeps_the_default() {
    let base = network_text(MAINLINE_DEFAULT, &signaling_with_relay(None), YGG_TWO_PEERS);
    let settings = ServerConfig::from_text(&base, &ServerOverrides::default())
        .unwrap()
        .connection();
    assert!(!settings.slow_failover);
}

#[test]
fn connection_settings_require_network_for_composed_standby_and_exempt_direct() {
    use crate::ConnectionSettings;

    let direct_settings = ConnectionSettings {
        idle_ms: 9000,
        ..ConnectionSettings::default()
    };
    assert!(direct_settings.validate(false).is_ok());

    let signaling = signaling_with_relay(None);
    let network = network_text(MAINLINE_DEFAULT, &signaling, YGG_TWO_PEERS);
    let server = format!("fallback: standby\nconnection: {{\n    idle_ms: 9000\n}}\n{network}");
    assert!(matches!(
        ServerConfig::from_text(&server, &ServerOverrides::default()),
        Err(ConfigError::Validation {
            field: "connection.slow_failover",
            ..
        })
    ));
    let server = format!(
        "fallback: standby\nconnection: {{\n    idle_ms: 9000\n    slow_failover: true\n}}\n{network}"
    );
    assert!(ServerConfig::from_text(&server, &ServerOverrides::default()).is_ok());

    let composed_client = client_network_text(MAINLINE_DEFAULT, &signaling, YGG_TWO_PEERS);
    let client =
        format!("fallback: standby\nconnection: {{\n    idle_ms: 9000\n}}\n{composed_client}");
    assert!(matches!(
        ClientConfig::from_text(&client, &ClientOverrides::default()),
        Err(ConfigError::Validation {
            field: "connection.slow_failover",
            ..
        })
    ));
    let client = format!(
        "fallback: standby\nconnection: {{\n    idle_ms: 9000\n    slow_failover: true\n}}\n{composed_client}"
    );
    assert_eq!(
        ClientConfig::from_text(&client, &ClientOverrides::default())
            .unwrap()
            .connection(),
        ConnectionSettings {
            idle_ms: 9000,
            slow_failover: true,
            ..ConnectionSettings::default()
        }
    );
}

#[test]
fn composed_signal_fallback_is_accepted_without_slow_failover() {
    use crate::config::Fallback;

    let signaling = signaling_with_relay(None);
    let server_network = network_text(MAINLINE_DEFAULT, &signaling, YGG_TWO_PEERS);
    let server =
        format!("fallback: signal\nconnection: {{\n    idle_ms: 9000\n}}\n{server_network}");
    let server = ServerConfig::from_text(&server, &ServerOverrides::default()).unwrap();
    assert_eq!(server.fallback(), Fallback::Signal);

    let client_network = client_network_text(MAINLINE_DEFAULT, &signaling, YGG_TWO_PEERS);
    let client =
        format!("fallback: signal\nconnection: {{\n    idle_ms: 9000\n}}\n{client_network}");
    let client = ClientConfig::from_text(&client, &ClientOverrides::default()).unwrap();
    assert_eq!(client.fallback(), Fallback::Signal);
}
