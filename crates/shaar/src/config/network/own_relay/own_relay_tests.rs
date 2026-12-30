//! Parsing tests for the Server-only `network.own_relay` settings.

use std::net::SocketAddr;
use std::path::Path;

use crate::config::{
    ClientConfig, ClientOverrides, ConfigError, ServerConfig, ServerOverrides, ValidationKind,
};

const KEY_FILE: &str = "network.own_relay.key_file";
const LISTEN: &str = "network.own_relay.listen";
const KEYS: &str = "network.own_relay.keys";

fn relay_text(body: &str) -> String {
    super::network_text(
        super::MAINLINE_DEFAULT,
        "    signaling: {}\n",
        &format!("    own_relay: {{\n{body}    }}\n{}", super::YGG_TWO_PEERS),
    )
}

fn parse(body: &str) -> Result<ServerConfig, ConfigError> {
    ServerConfig::from_text(&relay_text(body), &ServerOverrides::default())
}

fn relay(config: &ServerConfig) -> &crate::config::OwnRelayNetwork {
    config
        .network()
        .expect("network")
        .own_relay()
        .expect("own relay")
}

fn assert_validation(error: ConfigError, field: &'static str, kind: ValidationKind) {
    assert!(
        matches!(error, ConfigError::Validation { field: actual, kind: actual_kind } if actual == field && actual_kind == kind),
        "{error:?}"
    );
}

#[test]
fn server_own_relay_parses_required_and_optional_fields() {
    let minimal =
        parse("        key_file:: keys/relay.key\n        listen: 192.0.2.40:7000\n").unwrap();
    let minimal = relay(&minimal);
    assert_eq!(minimal.key_file(), Path::new("keys/relay.key"));
    assert_eq!(
        minimal.listen(),
        "192.0.2.40:7000".parse::<SocketAddr>().unwrap()
    );
    assert!(minimal.keys().is_none());
    assert_eq!(minimal.max_reservations(), None);

    // Ed25519 public-key hex syntax used by the existing ktav fixtures.
    let key = super::RFC8032_PUB_HEX;
    let configured = parse(&format!(
        "        key_file:: keys/relay.key\n        listen: 192.0.2.40:7000\n        keys: [\n            {key}\n        ]\n"
    )).unwrap();
    let configured = relay(&configured);
    assert_eq!(configured.keys().expect("keys").len(), 1);
    let with_limit = parse("        key_file:: keys/relay.key\n        listen: 192.0.2.40:7000\n        max_reservations: 12\n").unwrap();
    assert_eq!(relay(&with_limit).max_reservations(), Some(12));
    assert_validation(
        parse("        key_file:: keys/relay.key\n        listen: 192.0.2.40:7000\n        max_reservations: nope\n").unwrap_err(),
        "network.own_relay.max_reservations",
        ValidationKind::InvalidInteger,
    );
}

#[test]
fn own_relay_accepts_more_than_startup_app_peer_limit() {
    let keys = std::iter::repeat_n(super::RFC8032_PUB_HEX, 257)
        .collect::<Vec<_>>()
        .join("\n            ");
    let configured = parse(&format!(
        "        key_file:: keys/relay.key\n        listen: 192.0.2.40:7000\n        keys: [\n            {keys}\n        ]\n"
    ))
    .unwrap();
    assert_eq!(relay(&configured).keys().expect("keys").len(), 257);
}

#[test]
fn own_relay_missing_required_fields_name_the_missing_field() {
    assert_validation(
        parse("        listen: 192.0.2.40:7000\n").unwrap_err(),
        KEY_FILE,
        ValidationKind::MissingRequired,
    );
    assert_validation(
        parse("        key_file:: keys/relay.key\n").unwrap_err(),
        LISTEN,
        ValidationKind::MissingRequired,
    );
}

#[test]
fn own_relay_refuses_invalid_listen_addresses_by_field() {
    for listen in ["0.0.0.0:7000", "239.1.2.3:7000", "192.0.2.40:0", ":7000"] {
        let error = parse(&format!(
            "        key_file:: keys/relay.key\n        listen: {listen}\n"
        ))
        .unwrap_err();
        assert_validation(error, LISTEN, ValidationKind::InvalidAddress);
    }
    let error =
        parse("        key_file:: keys/relay.key\n        listen: relay.example.org:7000\n")
            .unwrap_err();
    assert_validation(error, LISTEN, ValidationKind::InvalidAddress);
}

#[test]
fn own_relay_refuses_empty_key_file_and_bad_or_empty_keys() {
    assert_validation(
        parse("        key_file:: \n        listen: 192.0.2.40:7000\n").unwrap_err(),
        KEY_FILE,
        ValidationKind::EmptyPath,
    );
    assert_validation(parse("        key_file:: keys/relay.key\n        listen: 192.0.2.40:7000\n        keys: []\n").unwrap_err(), KEYS, ValidationKind::TooFew);
    let secret = "this-is-not-a-key-secret";
    let error = parse(&format!("        key_file:: keys/relay.key\n        listen: 192.0.2.40:7000\n        keys: [ {secret} ]\n")).unwrap_err();
    assert_validation(error, KEYS, ValidationKind::InvalidKey);
}

#[test]
fn own_relay_debug_and_validation_errors_redact_paths_and_key_text() {
    let path = "private-relay-identity-path.key";
    let valid = parse(&format!(
        "        key_file:: {path}\n        listen: 192.0.2.40:7000\n"
    ))
    .unwrap();
    assert!(!format!("{:?}", relay(&valid)).contains(path));

    let secret = "unique-secret-invalid-peer-key";
    let error = parse(&format!(
        "        key_file:: {path}\n        listen: 192.0.2.40:7000\n        keys: [ {secret} ]\n"
    ))
    .unwrap_err();
    let display = error.to_string();
    let debug = format!("{error:?}");
    assert!(display.contains(KEYS), "{display}");
    assert!(debug.contains(KEYS), "{debug}");
    for shown in [display, debug] {
        assert!(!shown.contains(secret), "leaked key text: {shown}");
        assert!(!shown.contains(path), "leaked path: {shown}");
    }
}

#[test]
fn own_relay_is_rejected_in_client_config() {
    let text = super::client_network_text(
        super::MAINLINE_DEFAULT,
        "    signaling: {}\n",
        &format!(
            "{}    own_relay: {{\n        key_file:: keys/relay.key\n        listen: 192.0.2.40:7000\n    }}\n",
            super::YGG_TWO_PEERS
        ),
    );
    let error = ClientConfig::from_text(&text, &ClientOverrides::default()).unwrap_err();
    assert!(matches!(
        error,
        ConfigError::Validation {
            field: "network.own_relay",
            kind: ValidationKind::NotApplicable
        }
    ));
}

#[test]
fn own_relay_unknown_field_is_rejected_by_generic_schema_error() {
    let error = parse("        key_file:: keys/relay.key\n        listen: 192.0.2.40:7000\n        unexpected: true\n").unwrap_err();
    assert!(
        matches!(error, ConfigError::Parsing { kind: "schema", .. }),
        "{error:?}"
    );
    assert_eq!(error.to_string(), "configuration parse error (schema)");
}
