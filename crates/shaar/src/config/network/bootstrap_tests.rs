//! Host-name bootstrap entries: accepted shapes, rejected shapes, the shared
//! 1..=4 bound and redaction. Parsing only; nothing is resolved here. Also
//! the `network.bootstrap_dns` mode spelling and its rejection classes.

use std::net::{Ipv4Addr, SocketAddrV4};

use crate::config::{
    BootstrapDns, ClientConfig, ClientOverrides, ConfigError, ServerConfig, ServerOverrides,
    ValidationKind,
};

use super::bootstrap::host_for_tests;

const FIELD: &str = "network.mainline.bootstrap";
const REST: &str = concat!(
    "    signaling: {\n",
    "        bind: 0.0.0.0:0\n",
    "    }\n",
    "    ygg: {\n",
    "        peers: [\n",
    "            tcp://127.0.0.1:9001\n",
    "        ]\n",
    "    }\n",
);
// RFC 8032 § 7.1 test-vector 1 Ed25519 public key (client fixture only).
const RFC8032_PUB_HEX: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
/// `mainline` section with one numeric entry (the bootstrap list is required).
const MAINLINE_ONE: &str = concat!(
    "    mainline: {\n",
    "        bootstrap: [\n",
    "            192.0.2.10:6881\n",
    "        ]\n",
    "    }\n",
);

fn text(entries: &[&str]) -> String {
    let mut lines = String::new();
    for entry in entries {
        lines.push_str(&format!("            {entry}\n"));
    }
    format!(
        concat!(
            "target: 127.0.0.1:9000\nnetwork: {{\n    mainline: {{\n        bootstrap: [\n{lines}",
            "        ]\n    }}\n",
            "{REST}}}\n"
        ),
        lines = lines,
        REST = REST
    )
}

fn parse(entries: &[&str]) -> Result<ServerConfig, ConfigError> {
    ServerConfig::from_text(&text(entries), &ServerOverrides::default())
}

fn rejected(entry: &str) -> ValidationKind {
    match parse(&[entry]) {
        Err(ConfigError::Validation { field, kind }) => {
            assert_eq!(field, FIELD, "{entry}");
            kind
        }
        other => panic!("{entry} must be rejected, got {other:?}"),
    }
}

#[test]
fn host_names_and_numeric_entries_are_kept_apart_in_order() {
    let config = parse(&[
        "router.bittorrent.com:6881",
        "192.0.2.10:6881",
        "dht.libtorrent.org:25401",
        "localhost:6881",
    ])
    .unwrap();
    let mainline = config.network().unwrap().mainline().unwrap();
    assert_eq!(
        mainline.bootstrap(),
        [SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 6881)]
    );
    assert_eq!(
        mainline.hosts(),
        [
            host_for_tests("router.bittorrent.com", 6881),
            host_for_tests("dht.libtorrent.org", 25401),
            host_for_tests("localhost", 6881),
        ]
    );
}

#[test]
fn numeric_only_entries_have_no_hosts() {
    let config = parse(&["192.0.2.10:6881"]).unwrap();
    assert!(
        config
            .network()
            .unwrap()
            .mainline()
            .unwrap()
            .hosts()
            .is_empty()
    );
}

#[test]
fn malformed_host_names_are_rejected_without_echo() {
    let long_label = format!("{}.example:1", "a".repeat(64));
    let long_name = format!("{}example:1", "abcdefghi.".repeat(25));
    for entry in [
        "-bad.example:6881",
        "bad-.example:6881",
        "bad..example:6881",
        "bad.example.:6881",
        "bad_host.example:6881",
        "1.2.3:6881",
        "999.1.1.1:6881",
        "host.example:",
        "host.example:+5",
        "host.example:65536",
        "host.example",
        long_label.as_str(),
        long_name.as_str(),
    ] {
        assert_eq!(rejected(entry), ValidationKind::InvalidAddress, "{entry}");
    }
    let err = parse(&["bad_host.example:6881"]).unwrap_err();
    for shown in [err.to_string(), format!("{err:?}")] {
        assert!(!shown.contains("bad_host"), "{shown}");
    }
}

#[test]
fn a_host_with_port_zero_is_an_invalid_port() {
    assert_eq!(
        rejected("router.bittorrent.com:0"),
        ValidationKind::InvalidPort
    );
}

#[test]
fn label_and_name_bounds_are_inclusive() {
    let label = format!("{}.example:1", "a".repeat(63));
    assert!(parse(&[label.as_str()]).is_ok());
    // 253 bytes: 25 labels of nine letters and a dot, then a 3-byte label.
    let name = format!("{}abc:1", "abcdefghi.".repeat(25));
    assert_eq!(name.len() - 2, 253);
    assert!(parse(&[name.as_str()]).is_ok());
}

#[test]
fn hosts_count_toward_the_four_entry_bound() {
    let five = [
        "a.example:1",
        "b.example:1",
        "192.0.2.10:6881",
        "c.example:1",
        "d.example:1",
    ];
    assert!(matches!(
        parse(&five),
        Err(ConfigError::Validation {
            field: FIELD,
            kind: ValidationKind::TooMany
        })
    ));
    assert!(parse(&five[..4]).is_ok());
}

// ---------------------------------------------------------------------------
// `network.bootstrap_dns` mode parsing (moved here from the shared tests to
// keep that file within its line bound); identical cases for both roles.
// ---------------------------------------------------------------------------

/// Server config text with one `bootstrap_dns` line inside `network`.
fn server_mode_text(line: &str) -> String {
    format!("target: 127.0.0.1:9000\nnetwork: {{\n{line}{MAINLINE_ONE}{REST}}}\n")
}

/// Client config text with one `bootstrap_dns` line inside `network`.
fn client_mode_text(line: &str) -> String {
    format!("server: {RFC8032_PUB_HEX}\nnetwork: {{\n{line}{MAINLINE_ONE}{REST}}}\n")
}

fn assert_redacted(err: &ConfigError, forbidden: &[&str]) {
    let display = err.to_string();
    let debug = format!("{err:?}");
    for forbidden in forbidden {
        assert!(!display.contains(forbidden), "Display leaked {forbidden:?}");
        assert!(!debug.contains(forbidden), "Debug leaked {forbidden:?}");
    }
}

#[test]
fn bootstrap_dns_defaults_to_verified_and_accepts_both_spellings() {
    // Omitted: the shared default is `verified` for both roles.
    let text = server_mode_text("");
    let cfg = ServerConfig::from_text(&text, &ServerOverrides::default()).unwrap();
    assert_eq!(
        cfg.network().unwrap().bootstrap_dns(),
        BootstrapDns::Verified
    );
    let text = client_mode_text("");
    let cfg = ClientConfig::from_text(&text, &ClientOverrides::default()).unwrap();
    assert_eq!(
        cfg.network().unwrap().bootstrap_dns(),
        BootstrapDns::Verified
    );

    // Explicit spellings round-trip for both roles.
    let spellings = [
        ("verified", BootstrapDns::Verified),
        ("system", BootstrapDns::System),
    ];
    for (spelling, expected) in spellings {
        let line = format!("    bootstrap_dns: {spelling}\n");
        let text = server_mode_text(&line);
        let cfg = ServerConfig::from_text(&text, &ServerOverrides::default()).unwrap();
        assert_eq!(
            cfg.network().unwrap().bootstrap_dns(),
            expected,
            "{spelling}"
        );
        let text = client_mode_text(&line);
        let cfg = ClientConfig::from_text(&text, &ClientOverrides::default()).unwrap();
        assert_eq!(
            cfg.network().unwrap().bootstrap_dns(),
            expected,
            "{spelling}"
        );
    }
}

#[test]
fn an_invalid_bootstrap_dns_spelling_names_the_field_only() {
    let line = "    bootstrap_dns: opportunistic\n";
    let server_text = server_mode_text(line);
    let err = ServerConfig::from_text(&server_text, &ServerOverrides::default()).unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Validation {
            field: "network.bootstrap_dns",
            kind: ValidationKind::InvalidEnum
        }
    ));
    assert_redacted(&err, &["opportunistic"]);

    let client_text = client_mode_text(line);
    let err = ClientConfig::from_text(&client_text, &ClientOverrides::default()).unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Validation {
            field: "network.bootstrap_dns",
            kind: ValidationKind::InvalidEnum
        }
    ));
    assert_redacted(&err, &["opportunistic"]);
}

#[test]
fn a_duplicated_bootstrap_dns_field_is_rejected_for_both_roles() {
    // ktav rejects a duplicate key at parse time; the error is a static
    // parsing class that names the canonical schema field (the duplicated
    // leaf uniquely identifies it) and never echoes either value.
    let line = "    bootstrap_dns: system\n    bootstrap_dns: verified\n";
    let text = server_mode_text(line);
    let err = ServerConfig::from_text(&text, &ServerOverrides::default()).unwrap_err();
    assert!(matches!(
        &err,
        ConfigError::Parsing {
            kind: "syntax",
            field: Some("network.bootstrap_dns"),
            ..
        }
    ));
    assert!(err.to_string().contains("network.bootstrap_dns"), "{err}");
    assert_redacted(&err, &["system", "verified"]);
    let text = client_mode_text(line);
    let err = ClientConfig::from_text(&text, &ClientOverrides::default()).unwrap_err();
    assert!(matches!(
        &err,
        ConfigError::Parsing {
            kind: "syntax",
            field: Some("network.bootstrap_dns"),
            ..
        }
    ));
    assert!(err.to_string().contains("network.bootstrap_dns"), "{err}");
    assert_redacted(&err, &["system", "verified"]);
}
