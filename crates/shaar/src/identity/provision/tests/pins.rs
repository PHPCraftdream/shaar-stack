#![forbid(unsafe_code)]
//! Malformed Client pins are refused before any filesystem effect, with a redacted error.
use super::*;
use crate::config::{ConfigError, ValidationKind as VK};

/// Redacted-validation contract for a rejected client pin: exact variant,
/// field named, payload and newlines never echoed by Display or Debug.
fn assert_pin_rejected(err: &ConfigError, field: &'static str, kind: VK, payload: &str) {
    let ConfigError::Validation {
        field: got,
        kind: got_kind,
    } = err
    else {
        panic!("unexpected error: {err}")
    };
    assert!(
        *got == field && *got_kind == kind,
        "unexpected error: {err}"
    );
    for text in [err.to_string(), format!("{err:?}")] {
        assert!(text.contains(field), "field missing from: {text}");
        assert!(!text.contains(payload), "rejected value leaked in: {text}");
        assert!(!text.contains('\n'), "newline leaked in: {text:?}");
    }
}

/// Provision attempts on a fresh Client role through `provision_with`: exact
/// redacted variant on the wrapped [`ProvisionError::Config`], and the fresh
/// base directory stays empty.
#[tokio::test]
async fn provision_client_rejects_malformed_pins_before_any_write() {
    let valid_key = hex(&Identity::from_seed([3; 32]).public_key_bytes());
    let bad_key = "nothex".repeat(12);
    let cases = [
        (
            Some("0123\nSENTINELKEY"),
            None,
            "server",
            VK::InvalidKey,
            "SENTINELKEY",
        ),
        (
            Some(valid_key.as_str()),
            Some("127.0.0.1:9\nSENTINELADDR"),
            "server_address",
            VK::InvalidAddress,
            "SENTINELADDR",
        ),
        (
            Some(bad_key.as_str()),
            None,
            "server",
            VK::InvalidKey,
            "nothexnothex",
        ),
        (
            Some(valid_key.as_str()),
            Some("999.9.9.9:5"),
            "server_address",
            VK::InvalidAddress,
            "999.9.9.9:5",
        ),
        (
            Some(valid_key.as_str()),
            Some("127.0.0.1:0"),
            "server_address",
            VK::InvalidAddress,
            "127.0.0.1:0",
        ),
    ];
    for (key, address, field, kind, payload) in cases {
        let dir = FixtureDir::new();
        let err = provision_with(Role::Client, &dir.0, key, address, NetworkChoice::Private)
            .await
            .unwrap_err();
        let ProvisionError::Config(e) = &err else {
            panic!("unexpected error: {err:?}")
        };
        assert_pin_rejected(e, field, kind, payload);
        assert!(
            !err.to_string().contains(payload) && !format!("{err:?}").contains(payload),
            "leak: {err:?}"
        );
        assert!(
            std::fs::read_dir(&dir.0).unwrap().next().is_none(),
            "fixture base dir unexpectedly non-empty: provisioning had a side effect"
        );
        assert!(!role_dir(&dir.0, Role::Client).exists());
    }
}

#[tokio::test]
async fn provision_client_rejects_control_char_server_key_before_any_write() {
    let dir = FixtureDir::new();
    let err = provision(Role::Client, &dir.0, Some("0123\nSENTINELKEY"), None)
        .await
        .unwrap_err();
    let ProvisionError::Config(e) = &err else {
        panic!("unexpected error: {err:?}")
    };
    assert_pin_rejected(e, "server", VK::InvalidKey, "SENTINELKEY");
    assert!(
        std::fs::read_dir(&dir.0).unwrap().next().is_none(),
        "fixture base dir unexpectedly non-empty: provisioning had a side effect"
    );
    assert!(!role_dir(&dir.0, Role::Client).exists());
}

#[test]
fn client_config_text_rejects_malformed_pins_and_keeps_valid_ones() {
    let paths = ProvisionPaths {
        dir: PathBuf::from("dir"),
        config: PathBuf::from("dir/client.ktav"),
        key: PathBuf::from("dir/shaar.key"),
        allowlist: None,
    };
    let bad_key = "nothex".repeat(12);
    let addr = "server_address";
    for (key, address, field, kind, payload) in [
        (
            Some("bad\nSENTINELKEY"),
            None,
            "server",
            VK::InvalidKey,
            "SENTINELKEY",
        ),
        (
            None,
            Some("127.0.0.1:9\rSENTINELADDR"),
            addr,
            VK::InvalidAddress,
            "SENTINELADDR",
        ),
        (
            Some(bad_key.as_str()),
            None,
            "server",
            VK::InvalidKey,
            "nothexnothex",
        ),
    ] {
        let err = client_config_text(&paths, key, address).unwrap_err();
        assert_pin_rejected(&err, field, kind, payload);
    }
    // Valid pins still pass and produce the exact generated lines.
    let key = hex(&Identity::from_seed([6; 32]).public_key_bytes());
    let text =
        client_config_text(&paths, Some(key.as_str()), Some("127.0.0.1:9")).expect("valid pins");
    assert!(
        text.contains(&format!("server:: {key}\n"))
            && text.contains("server_address:: 127.0.0.1:9\n")
    );
}
