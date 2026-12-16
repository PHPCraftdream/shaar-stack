//! Configuration edits: one key changes, every comment survives, an invalid result is refused.

use super::*;
use crate::config::{ConfigError, ValidationKind};

const SERVER: &str = "## Sha'ar Server configuration\n## keep me\ntarget: 127.0.0.1:8080\nkey_file:: server.key\nallowlist_path:: allowed.txt\n";
const CLIENT: &str = "## client file\nserver:: d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\nserver_address:: 198.51.100.8:49152\nkey_file:: shaar.key\n";

fn string_of(text: &str, key: &str) -> Option<String> {
    ktav::parse(text)
        .ok()?
        .as_object()?
        .get(key)?
        .as_str()
        .map(str::to_owned)
}
fn invalid(error: ConfigEditError) -> (&'static str, ValidationKind) {
    match error {
        ConfigEditError::Invalid(ConfigError::Validation { field, kind }) => (field, kind),
        other => panic!("expected a validation refusal, got {other:?}"),
    }
}

#[test]
fn setting_a_value_replaces_it_and_keeps_the_comments() {
    let edited = set_config_value(Role::Server, SERVER, "target", "127.0.0.1:9000").unwrap();
    assert!(edited.contains("## keep me"));
    assert_eq!(
        string_of(&edited, "target").as_deref(),
        Some("127.0.0.1:9000")
    );
    assert!(!edited.contains("8080"));
    assert!(edited.contains("key_file") && edited.contains("allowlist_path"));
    check_config_text(Role::Server, &edited, true).unwrap();
}

#[test]
fn digit_only_value_remains_a_string_after_setting() {
    // Digit-only literals stay strings when edited.
    let edited = set_config_value(Role::Server, SERVER, "key_file", "123").unwrap();
    assert_eq!(string_of(&edited, "key_file").as_deref(), Some("123"));
}

#[test]
fn setting_an_absent_key_appends_it_once() {
    let edited = set_config_value(Role::Server, SERVER, "fallback", "signal").unwrap();
    assert_eq!(edited.matches("fallback").count(), 1);
    assert_eq!(string_of(&edited, "fallback").as_deref(), Some("signal"));
    // Setting it again changes the same line.
    let again = set_config_value(Role::Server, &edited, "fallback", "standby").unwrap();
    assert_eq!(again.matches("fallback").count(), 1);
    assert_eq!(string_of(&again, "fallback").as_deref(), Some("standby"));
}

#[test]
fn a_file_without_its_required_value_can_be_edited_step_by_step() {
    let fresh = "## generated\nkey_file:: server.key\nallowlist_path:: allowed.txt\n";
    assert!(check_config_text(Role::Server, fresh, true).is_err());
    assert!(check_config_text(Role::Server, fresh, false).is_ok());
    let with_bind = set_config_value(Role::Server, fresh, "bind", "127.0.0.1:7000").unwrap();
    assert_eq!(
        string_of(&with_bind, "bind").as_deref(),
        Some("127.0.0.1:7000")
    );
    let with_target =
        set_config_value(Role::Server, &with_bind, "target", "127.0.0.1:8080").unwrap();
    check_config_text(Role::Server, &with_target, true).unwrap();
    let keyless = "## client\nkey_file:: shaar.key\n";
    assert!(check_config_text(Role::Client, keyless, true).is_err());
    let edited = set_config_value(
        Role::Client,
        keyless,
        "server",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    )
    .unwrap();
    check_config_text(Role::Client, &edited, false).unwrap();
}

fn refused(result: Result<(), ConfigError>) -> (&'static str, ValidationKind) {
    match result {
        Err(ConfigError::Validation { field, kind }) => (field, kind),
        other => panic!("expected a validation refusal, got {other:?}"),
    }
}

fn composed_server() -> String {
    set_config_network(Role::Server, SERVER, NetworkChoice::Public).unwrap()
}

#[test]
fn the_encrypted_pair_can_be_set_in_either_order_and_the_strict_check_wants_both() {
    let base = composed_server();
    let mode = set_config_value(Role::Server, &base, "publish_address", "encrypted").unwrap();
    assert_eq!(
        refused(check_config_text(Role::Server, &mode, true)),
        ("address_key_file", ValidationKind::MissingRequired)
    );
    let both =
        set_config_value(Role::Server, &mode, "address_key_file", "/keys/address.key").unwrap();
    check_config_text(Role::Server, &both, true).unwrap();

    let key =
        set_config_value(Role::Server, &base, "address_key_file", "/keys/address.key").unwrap();
    assert_eq!(
        refused(check_config_text(Role::Server, &key, true)),
        ("address_key_file", ValidationKind::NotApplicable)
    );
    let other_order = set_config_value(Role::Server, &key, "publish_address", "encrypted").unwrap();
    check_config_text(Role::Server, &other_order, true).unwrap();
    assert!(other_order.contains("## keep me"));
    assert_eq!(other_order.matches("address_key_file").count(), 1);
}

#[test]
fn a_half_set_pair_does_not_hide_other_invalid_values() {
    let base = composed_server();
    let half = set_config_value(Role::Server, &base, "publish_address", "encrypted").unwrap();
    let bad_target = set_config_value(Role::Server, &half, "target", "8.8.8.8:80").unwrap_err();
    assert_eq!(invalid(bad_target), ("target", ValidationKind::NotLoopback));
    let misspelt =
        set_config_value(Role::Server, &base, "publish_address", "Encrypted").unwrap_err();
    assert_eq!(
        invalid(misspelt),
        ("publish_address", ValidationKind::InvalidEnum)
    );
}

#[test]
fn unsetting_one_half_of_the_pair_is_allowed_and_the_strict_check_still_refuses_it() {
    let base = composed_server();
    let mode = set_config_value(Role::Server, &base, "publish_address", "encrypted").unwrap();
    let both =
        set_config_value(Role::Server, &mode, "address_key_file", "/keys/address.key").unwrap();
    let without_mode = unset_config_key(Role::Server, &both, "publish_address").unwrap();
    assert_eq!(
        refused(check_config_text(Role::Server, &without_mode, true)),
        ("address_key_file", ValidationKind::NotApplicable)
    );
    let clean = unset_config_key(Role::Server, &without_mode, "address_key_file").unwrap();
    check_config_text(Role::Server, &clean, true).unwrap();
}

#[test]
fn a_client_key_file_without_a_network_object_stays_refused() {
    let error = set_config_value(
        Role::Client,
        CLIENT,
        "address_key_file",
        "/keys/address.key",
    )
    .unwrap_err();
    assert_eq!(
        invalid(error),
        ("address_key_file", ValidationKind::NotApplicable)
    );
}

#[test]
fn an_invalid_result_is_refused_with_the_field_and_kind() {
    assert_eq!(
        invalid(set_config_value(Role::Server, SERVER, "target", "192.0.2.1:80").unwrap_err()),
        ("target", ValidationKind::NotLoopback)
    );
    assert_eq!(
        invalid(set_config_value(Role::Server, SERVER, "fallback", "bogus").unwrap_err()),
        ("fallback", ValidationKind::InvalidEnum)
    );
    assert_eq!(
        invalid(set_config_value(Role::Server, SERVER, "publish_address", "sealed").unwrap_err()),
        ("publish_address", ValidationKind::InvalidEnum)
    );
    assert_eq!(
        invalid(set_config_value(Role::Client, CLIENT, "listen", "192.0.2.1:2222").unwrap_err()),
        ("listen", ValidationKind::NotLoopback)
    );
    assert_eq!(
        invalid(set_config_value(Role::Client, CLIENT, "server", "not a key").unwrap_err()),
        ("server", ValidationKind::InvalidKey)
    );
}

#[test]
fn unknown_keys_and_control_characters_are_refused_before_any_change() {
    assert!(matches!(
        set_config_value(Role::Server, SERVER, "network", "x"),
        Err(ConfigEditError::UnknownKey)
    ));
    assert!(matches!(
        set_config_value(Role::Server, SERVER, "listen", "127.0.0.1:1"),
        Err(ConfigEditError::UnknownKey)
    ));
    assert!(matches!(
        set_config_value(Role::Client, CLIENT, "target", "127.0.0.1:1"),
        Err(ConfigEditError::UnknownKey)
    ));
    assert!(matches!(
        set_config_value(Role::Server, SERVER, "target", "127.0.0.1:1\nfallback: x"),
        Err(ConfigEditError::ControlCharacter)
    ));
    assert!(matches!(
        unset_config_key(Role::Server, SERVER, "nope"),
        Err(ConfigEditError::UnknownKey)
    ));
    assert!(matches!(
        set_config_value(Role::Server, "target: {", "bind", "127.0.0.1:1"),
        Err(ConfigEditError::Syntax)
    ));
    assert!(editable_keys(Role::Server).contains(&"publish_address"));
    assert!(editable_keys(Role::Client).contains(&"server_address"));
}

#[test]
fn unsetting_removes_the_entry_and_is_idempotent() {
    let with_address = set_config_value(Role::Client, CLIENT, "listen", "127.0.0.1:3000").unwrap();
    assert_eq!(
        string_of(&with_address, "listen").as_deref(),
        Some("127.0.0.1:3000")
    );
    let without = unset_config_key(Role::Client, &with_address, "listen").unwrap();
    assert!(!without.contains("listen"));
    assert!(without.contains("## client file") && without.contains("server_address"));
    let again = unset_config_key(Role::Client, &without, "listen").unwrap();
    assert_eq!(again, without);
    // A required key may be removed while editing; the strict check then names it.
    let keyless = unset_config_key(Role::Client, CLIENT, "server").unwrap();
    assert!(matches!(
        check_config_text(Role::Client, &keyless, true),
        Err(ConfigError::Validation {
            field: "server",
            kind: ValidationKind::MissingRequired
        })
    ));
}

#[test]
fn the_network_shape_switches_between_public_and_private() {
    let public = set_config_network(Role::Server, SERVER, NetworkChoice::Public).unwrap();
    assert!(public.contains("network: {") && public.contains("dht.libtorrent.org:25401"));
    assert!(public.contains("## keep me"));
    let parsed = crate::config::ServerConfig::from_text(&public, &Default::default()).unwrap();
    assert!(parsed.network().is_some());
    // Switching to public twice leaves one network object.
    let twice = set_config_network(Role::Server, &public, NetworkChoice::Public).unwrap();
    assert_eq!(twice.matches("network: {").count(), 1);
    let private = set_config_network(Role::Server, &twice, NetworkChoice::Private).unwrap();
    assert!(!private.contains("network"));
    assert!(private.contains("target") && private.contains("## keep me"));
    // A key edit keeps a network object that is already there.
    let kept = set_config_value(Role::Server, &public, "fallback", "signal").unwrap();
    assert!(
        kept.contains("network: {") && string_of(&kept, "fallback").as_deref() == Some("signal")
    );
    // The composed shape refuses an explicit bind, so the edit is refused as a file would be.
    let bound = set_config_value(Role::Server, &public, "bind", "127.0.0.1:7000").unwrap_err();
    assert_eq!(invalid(bound), ("bind", ValidationKind::NotApplicable));
}

/// A hand-formatted Server file: blank lines, comments and odd spacing.
const SPACED: &str = "## head comment\n\ntarget:    127.0.0.1:8080\n## keep me\nkey_file::   server.key\n\nallowlist_path:: allowed.txt\n";
const PLAIN: &str =
    "target: 127.0.0.1:8080\n\n## keep\nkey_file:: server.key\nallowlist_path:: allowed.txt\n";
/// A `network` object with a comment line inside: ktav cannot patch it in place.
const COMMENTED_NETWORK: &str = "target: 127.0.0.1:8080\nnetwork: {\n    ## keep this\n    signaling: {\n        bind: 0.0.0.0:0\n    }\n}\nkey_file:: server.key\nallowlist_path:: allowed.txt\n";

#[test]
fn an_edit_changes_only_the_target_line_in_lf_and_crlf_files() {
    for eol in ["\n", "\r\n"] {
        let source = SPACED.replace('\n', eol);
        let before: Vec<&str> = source.split_inclusive('\n').collect();
        let out = set_config_value(Role::Server, &source, "target", "127.0.0.1:9000").unwrap();
        let after: Vec<&str> = out.split_inclusive('\n').collect();
        assert_eq!(after.len(), before.len(), "one line replaces one line");
        for (index, (old, new)) in before.iter().zip(&after).enumerate() {
            if old.starts_with("target") {
                assert!(
                    new.starts_with("target") && new.ends_with(eol),
                    "line {index}"
                );
            } else {
                assert_eq!(old, new, "line {index} is untouched");
            }
        }
        assert_eq!(string_of(&out, "target").as_deref(), Some("127.0.0.1:9000"));
    }
}

#[test]
fn a_bom_and_a_missing_final_line_end_survive_an_edit() {
    let source =
        "\u{feff}target: 127.0.0.1:8080\nkey_file:: server.key\nallowlist_path:: allowed.txt";
    let out = set_config_value(Role::Server, source, "target", "127.0.0.1:9000").unwrap();
    assert!(out.starts_with('\u{feff}'));
    assert!(out.ends_with("allowlist_path:: allowed.txt"));
    assert_eq!(string_of(&out, "target").as_deref(), Some("127.0.0.1:9000"));
}

#[test]
fn a_no_op_edit_returns_the_input_byte_identical() {
    let same = set_config_value(Role::Server, SPACED, "target", "127.0.0.1:8080").unwrap();
    assert_eq!(same, SPACED);
    let absent = unset_config_key(Role::Server, SPACED, "fallback").unwrap();
    assert_eq!(absent, SPACED);
}

#[tokio::test]
async fn a_no_op_config_command_reports_unchanged_and_writes_nothing() {
    let dir = fixture("unchanged");
    let path = dir.join("server.ktav");
    let text = format!(
        "## keep\ntarget:  127.0.0.1:8080\nkey_file:: {}\nallowlist_path:: allowed.txt\n",
        dir.join("server.key").display()
    );
    std::fs::write(&path, &text).unwrap();
    let set = ConfigAction::Set {
        key: "target".to_owned(),
        value: "127.0.0.1:8080".to_owned(),
    };
    let result = config_command(Role::Server, &path, set).await.unwrap();
    assert!(result[0].starts_with("unchanged: "), "{result:?}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    assert!(!dir.join("server.ktav.bak").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_file_that_is_not_ktav_is_refused_as_syntax_before_any_edit() {
    let broken = "target: {";
    let set = set_config_value(Role::Server, broken, "bind", "127.0.0.1:1");
    assert!(matches!(set, Err(ConfigEditError::Syntax)));
    let unset = unset_config_key(Role::Server, broken, "bind");
    assert!(matches!(unset, Err(ConfigEditError::Syntax)));
    let network = set_config_network(Role::Server, broken, NetworkChoice::Public);
    assert!(matches!(network, Err(ConfigEditError::Syntax)));
}

#[test]
fn the_public_network_is_appended_once_with_its_header_and_removed_with_it() {
    let public = set_config_network(Role::Server, PLAIN, NetworkChoice::Public).unwrap();
    assert!(public.starts_with(PLAIN), "the earlier bytes are untouched");
    assert_eq!(
        public
            .matches("## Public networks, written by init")
            .count(),
        1
    );
    assert_eq!(public.matches("network: {").count(), 1);
    // The same object again is a byte-identical no-op: one object, one header.
    let twice = set_config_network(Role::Server, &public, NetworkChoice::Public).unwrap();
    assert_eq!(twice, public);
    let private = set_config_network(Role::Server, &twice, NetworkChoice::Private).unwrap();
    assert!(private.starts_with("target: 127.0.0.1:8080\n\n## keep\n"));
    assert!(!private.contains("network:") && !private.contains("Public networks"));
    // Line-range removal drops the header plus the entry: the bytes come back
    // exactly, so the oracle is byte equality (parse equality still holds).
    assert_eq!(private, PLAIN, "only the network entry and its header went");
    assert_eq!(ktav::parse(&private).unwrap(), ktav::parse(PLAIN).unwrap());
}

#[test]
fn only_the_exact_generated_header_goes_with_the_network_object() {
    let public = set_config_network(Role::Server, PLAIN, NetworkChoice::Public).unwrap();
    // A header the user edited stays when the object is removed.
    let edited = public.replacen("## Public networks, written by init", "## Mine", 1);
    let private = set_config_network(Role::Server, &edited, NetworkChoice::Private).unwrap();
    assert!(private.contains("## Mine") && !private.contains("network:"));
    // A CRLF file does not carry the byte-exact LF header: it stays too.
    let crlf = public.replace('\n', "\r\n");
    let private = set_config_network(Role::Server, &crlf, NetworkChoice::Private).unwrap();
    assert!(private.contains("## Public networks, written by init"));
    assert!(!private.contains("network:"));
    // An owner comment glued in front of the exact header keeps all of its
    // bytes: the no-longer-exact header stays and only the object goes.
    let header = generated_header_text();
    let at = public.find(header).unwrap();
    let owned = format!(
        "{}## Owner note {}{}",
        &public[..at],
        header,
        &public[at + header.len()..]
    );
    let private = set_config_network(Role::Server, &owned, NetworkChoice::Private).unwrap();
    assert!(private.starts_with(PLAIN), "the earlier plain bytes stay");
    assert!(
        private.contains(format!("## Owner note {header}").as_str()),
        "the header stays contiguous"
    );
    assert!(!private.contains("network:"), "the network entry goes");
    assert_eq!(ktav::parse(&private).unwrap(), ktav::parse(PLAIN).unwrap());
}

#[test]
fn a_network_object_with_comment_lines_is_refused_in_place_and_left_alone() {
    let public = set_config_network(Role::Server, COMMENTED_NETWORK, NetworkChoice::Public);
    assert!(matches!(public, Err(ConfigEditError::NoLosslessEdit)));
    let private = set_config_network(Role::Server, COMMENTED_NETWORK, NetworkChoice::Private);
    assert!(matches!(private, Err(ConfigEditError::NoLosslessEdit)));
}

#[tokio::test]
async fn writing_replaces_the_file_atomically_and_keeps_one_backup() {
    let dir = std::env::current_dir()
        .unwrap()
        .join("target/provision-admin-fixtures");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("edit-{}.ktav", std::process::id()));
    let _ = std::fs::remove_file(&path);
    write_replacing(&path, "one\n".to_owned(), true)
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "one\n");
    let backup = dir.join(format!("edit-{}.ktav.bak", std::process::id()));
    assert!(!backup.exists(), "nothing to back up on the first write");
    write_replacing(&path, "two\n".to_owned(), true)
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "two\n");
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), "one\n");
    write_replacing(&path, "three\n".to_owned(), false)
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), "one\n");
    assert!(
        !dir.join(format!("edit-{}.ktav.tmp", std::process::id()))
            .exists()
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&backup);
}

fn fixture(name: &str) -> std::path::PathBuf {
    let dir = std::env::current_dir()
        .unwrap()
        .join("target/provision-admin-fixtures")
        .join(format!("{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn the_config_command_shows_edits_and_checks_a_server_file() {
    let dir = fixture("command");
    let key = dir.join("server.key");
    let identity = crate::identity::Identity::create_new(&key).await.unwrap();
    let allowed = dir.join("allowed.txt");
    std::fs::write(&allowed, "# nobody yet\n").unwrap();
    let path = dir.join("server.ktav");
    let text = format!(
        "## keep\nkey_file:: {}\nallowlist_path:: {}\n",
        key.display(),
        allowed.display()
    );
    std::fs::write(&path, &text).unwrap();

    let shown = config_command(Role::Server, &path, ConfigAction::Show)
        .await
        .unwrap();
    assert_eq!(shown.join("\n") + "\n", text);
    // Not yet startable: the strict check names the missing target.
    let missing = config_command(Role::Server, &path, ConfigAction::Check)
        .await
        .unwrap_err();
    assert!(missing.contains("target"), "{missing}");

    let set = ConfigAction::Set {
        key: "target".to_owned(),
        value: "127.0.0.1:8080".to_owned(),
    };
    let done = config_command(Role::Server, &path, set.clone())
        .await
        .unwrap();
    assert!(
        done[0].starts_with("updated: ") && done[1].contains(".bak"),
        "{done:?}"
    );
    assert_eq!(
        string_of(&std::fs::read_to_string(&path).unwrap(), "target").as_deref(),
        Some("127.0.0.1:8080")
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("server.ktav.bak")).unwrap(),
        text
    );
    let again = config_command(Role::Server, &path, set).await.unwrap();
    assert!(again[0].starts_with("unchanged: "), "{again:?}");

    let checked = config_command(Role::Server, &path, ConfigAction::Check)
        .await
        .unwrap();
    assert!(checked[0].starts_with("ok: "));
    assert_eq!(
        checked[1],
        format!(
            "public_key={}",
            crate::startup::facade::PeerKey::of(&identity)
        )
    );
    let refused = config_command(
        Role::Server,
        &path,
        ConfigAction::Set {
            key: "target".to_owned(),
            value: "192.0.2.1:80".to_owned(),
        },
    )
    .await
    .unwrap_err();
    assert!(
        refused.starts_with("target: ") && refused.contains("NotLoopback"),
        "{refused}"
    );
    let network = config_command(
        Role::Server,
        &path,
        ConfigAction::Network(NetworkChoice::Public),
    )
    .await
    .unwrap();
    assert!(network[0].starts_with("updated: "));
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .contains("dht.libtorrent.org")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_config_command_reports_a_missing_file_a_missing_key_and_an_oversized_file() {
    let dir = fixture("errors");
    let missing = config_command(Role::Client, &dir.join("none.ktav"), ConfigAction::Show)
        .await
        .unwrap_err();
    assert_eq!(missing, "could not read the configuration");
    let path = dir.join("client.ktav");
    std::fs::write(
        &path,
        "server:: d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\nkey_file:: absent.key\n",
    )
    .unwrap();
    let unloadable = config_command(Role::Client, &path, ConfigAction::Check)
        .await
        .unwrap_err();
    assert_eq!(unloadable, "could not load configured identity key");
    std::fs::write(&path, "#".repeat(crate::config::MAX_CONFIG_BYTES + 1)).unwrap();
    let big = config_command(Role::Client, &path, ConfigAction::Show)
        .await
        .unwrap_err();
    assert_eq!(big, "configuration exceeds size limit");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The five comment lines `init` writes above the generated `network` object.
fn generated_header_text() -> &'static str {
    let template = super::network::public_network_text();
    &template[..template.find("network:").unwrap()]
}

#[test]
fn a_header_copy_inside_the_network_object_refuses_the_private_removal() {
    // A pasted copy of the exact generated header sits at column zero inside
    // the `bootstrap` array: comment lines inside the container's removal
    // range make any removal lossy (ktav `remove.rs` refuses container
    // removal then), so `private` refuses and the original is only read.
    let input = format!(
        "target: 127.0.0.1:8080\nkey_file:: server.key\nallowlist_path:: allowed.txt\nnetwork: {{\n    mainline: {{\n        bootstrap: [\n{}network:6881\n        ]\n    }}\n    signaling: {{\n        bind: 0.0.0.0:0\n    }}\n}}\n",
        generated_header_text()
    );
    assert!(ktav::parse(&input).is_ok(), "the copy is ordinary content");
    let removed = set_config_network(Role::Server, &input, NetworkChoice::Private);
    assert!(matches!(removed, Err(ConfigEditError::NoLosslessEdit)));
}

#[test]
fn a_header_looking_verbatim_value_keeps_its_bytes_when_the_network_goes() {
    // The header-shaped lines live inside a verbatim `key_file` value, so
    // only the real object and the real header appended below it may go.
    let block = format!(
        "key_file: ((\n{}network: example\n))",
        generated_header_text()
    );
    let base = format!("target: 127.0.0.1:8080\n{block}\nallowlist_path:: allowed.txt\n");
    let public = set_config_network(Role::Server, &base, NetworkChoice::Public).unwrap();
    assert_eq!(
        public
            .matches("## Public networks, written by init")
            .count(),
        2,
        "one copy in the value, one real header"
    );
    let private = set_config_network(Role::Server, &public, NetworkChoice::Private).unwrap();
    assert!(
        private.contains(block.as_str()),
        "verbatim value bytes are unchanged"
    );
    assert_eq!(
        private
            .matches("## Public networks, written by init")
            .count(),
        1
    );
    // Removing the appended section restores the original bytes exactly.
    assert_eq!(private, base);
    assert_eq!(ktav::parse(&private).unwrap(), ktav::parse(&base).unwrap());
}

#[test]
fn an_explicit_root_object_gains_the_network_without_a_generated_header() {
    let root = "{\n    target: 127.0.0.1:8080\n    key_file:: server.key\n    allowlist_path:: allowed.txt\n}\n";
    let public = set_config_network(Role::Server, root, NetworkChoice::Public).unwrap();
    let parsed = ktav::parse(&public).unwrap();
    let object = parsed.as_object().unwrap();
    assert_eq!(
        object.get("target").and_then(|v| v.as_str()),
        Some("127.0.0.1:8080")
    );
    assert_eq!(
        object.get("key_file").and_then(|v| v.as_str()),
        Some("server.key")
    );
    assert_eq!(
        object.get("allowlist_path").and_then(|v| v.as_str()),
        Some("allowed.txt")
    );
    assert!(object.contains_key("network"), "the network object is set");
    // The object equals the network a normal composed `public` result carries.
    let normal = set_config_network(Role::Server, SERVER, NetworkChoice::Public).unwrap();
    let normal_value = ktav::parse(&normal).unwrap();
    let expected = normal_value
        .as_object()
        .unwrap()
        .get("network")
        .unwrap()
        .clone();
    assert_eq!(object.get("network"), Some(&expected));
    assert!(!public.contains("## Public networks, written by init"));
    // The explicit braces themselves are preserved byte-for-byte.
    assert!(public.starts_with("{\n"));
    assert_eq!(
        public.lines().last(),
        Some("}"),
        "the closing brace stays at column zero"
    );
    for line in [
        "    target: 127.0.0.1:8080\n",
        "    key_file:: server.key\n",
        "    allowlist_path:: allowed.txt\n",
    ] {
        assert!(public.contains(line), "{line:?} stays byte-equal");
    }
}

#[tokio::test]
async fn a_value_that_cannot_be_written_verbatim_names_only_the_setting() {
    // A comment-free fixture keeps the refusal purely about the value.
    let input = "target: 127.0.0.1:8080\nkey_file:: old.key\n";
    let error = set_config_value(Role::Server, input, "key_file", " )) ").unwrap_err();
    assert!(
        matches!(&error, ConfigEditError::UnsupportedValue { setting } if setting.as_str() == "key_file")
    );
    let shown = error.to_string();
    assert!(shown.contains("key_file"), "{shown}");
    assert!(
        !shown.contains(" )) "),
        "the value text is never shown: {shown}"
    );
    assert!(
        !shown.contains("comment lines"),
        "only the setting is named: {shown}"
    );
    let dir = fixture("verbatim");
    let path = dir.join("server.ktav");
    std::fs::write(&path, input).unwrap();
    let set = ConfigAction::Set {
        key: "key_file".to_owned(),
        value: " )) ".to_owned(),
    };
    let refused = config_command(Role::Server, &path, set).await.unwrap_err();
    assert!(
        !refused.contains("comment lines")
            && refused.contains("key_file")
            && !refused.contains(" )) "),
        "{refused}"
    );
    assert_eq!(
        std::fs::read(&path).unwrap().as_slice(),
        input.as_bytes(),
        "the file is untouched"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn awkward_string_values_round_trip_through_the_edited_file() {
    for value in [
        " padded ",
        "#lead",
        "hash # inside",
        ":lead",
        "inner:colon",
        "true",
        "false",
        "null",
        "C:\\Users\\operator\\shaar.key",
        "C:\\dir ends with a backslash\\",
    ] {
        let edited = set_config_value(Role::Server, SERVER, "key_file", value).unwrap();
        assert_eq!(
            string_of(&edited, "key_file").as_deref(),
            Some(value),
            "{value:?} parses back to the same string"
        );
    }
}

#[test]
fn a_file_at_the_size_limit_minus_two_still_edits() {
    let head = "target: 127.0.0.1:8080\npublish_address:: encrypted\nkey_file:: old.key\n";
    let padding = format!(
        "#{}\n",
        "#".repeat(crate::config::MAX_CONFIG_BYTES - 4 - head.len())
    );
    let text = format!("{head}{padding}");
    assert_eq!(text.len(), crate::config::MAX_CONFIG_BYTES - 2);
    let edited = set_config_value(Role::Server, &text, "key_file", "new.key").unwrap();
    assert_eq!(
        edited.len(),
        text.len(),
        "the same-length swap keeps the size"
    );
    assert!(
        edited.ends_with(padding.as_str()),
        "the padding suffix is unchanged"
    );
    assert_eq!(string_of(&edited, "key_file").as_deref(), Some("new.key"));
    assert_eq!(
        string_of(&edited, "publish_address").as_deref(),
        Some("encrypted")
    );
    check_config_text(Role::Server, &edited, false).unwrap();
}

#[test]
fn a_duplicated_schema_field_is_named_without_its_values() {
    let text = "target: 127.0.0.1:8080\nkey_file:: server.key\nallowlist_path:: allowed.txt\nprogram_threads: 8\nprogram_threads: 16\n";
    let error = set_config_value(Role::Server, text, "key_file", "new.key").unwrap_err();
    assert!(matches!(
        &error,
        ConfigEditError::SyntaxField("program_threads")
    ));
    let shown = error.to_string();
    assert!(shown.contains("program_threads"), "{shown}");
    assert!(
        !shown.contains('8') && !shown.contains("16"),
        "values never shown: {shown}"
    );
}
