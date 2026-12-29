//! Edge cases of the in-place editor: explicit roots, awkward values, size and field names.

use super::*;

/// The start of a Server loads the relay through the same function, so each refusal here is one of
/// the start too.
#[tokio::test]
async fn config_check_refuses_a_relay_that_could_not_start_and_names_the_field() {
    use crate::identity::Identity;
    use crate::startup::facade::PeerKey;

    let dir = fixture("own-relay");
    let at = |name: &str| dir.join(name).display().to_string();
    let server = Identity::create_new(dir.join("server.key")).await.unwrap();
    let relay = Identity::create_new(dir.join("relay.key")).await.unwrap();
    let sealed = Identity::generate().export_text().unwrap();
    let password = PasswordSources::new(Some("pw".to_owned()), None);
    import_key_encrypted(&dir.join("sealed.key"), &sealed, password)
        .await
        .unwrap();
    let client = PeerKey::of(&Identity::generate());
    let config = dir.join("server.ktav");
    let check = async |key: &str, allowed: String, keys: String| {
        std::fs::write(dir.join("allowed.txt"), allowed).unwrap();
        let text = format!(
            "target: 127.0.0.1:8080\nkey_file:: {}\nallowlist_path:: {}\nnetwork: {{\n    mainline: {{\n        bootstrap: [\n            192.0.2.10:6881\n        ]\n    }}\n    signaling: {{}}\n    ygg: {{\n        peers: [\n            tcp://127.0.0.1:9001\n        ]\n    }}\n    own_relay: {{\n        key_file:: {}\n        listen: 127.0.0.1:7000\n{keys}    }}\n}}\n",
            at("server.key"),
            at("allowed.txt"),
            at(key),
        );
        std::fs::write(&config, text).unwrap();
        config_command(Role::Server, &config, ConfigAction::Check).await
    };
    let listed = |key: PeerKey| format!("        keys: [\n            {key}\n        ]\n");
    let (none, client_line) = (String::new(), format!("{client}\n"));

    let checked = check("relay.key", client_line.clone(), none.clone()).await;
    assert!(checked.unwrap()[0].starts_with("ok: "));
    let checked = check("relay.key", "# none\n".to_owned(), listed(client)).await;
    assert!(checked.unwrap()[0].starts_with("ok: "));
    for (key, allowed, keys, field, kind) in [
        (
            "absent.key",
            client_line.clone(),
            none.clone(),
            "key_file",
            "RawRelayKeyRequired",
        ),
        (
            "sealed.key",
            client_line.clone(),
            none.clone(),
            "key_file",
            "RawRelayKeyRequired",
        ),
        (
            "server.key",
            client_line.clone(),
            none.clone(),
            "key_file",
            "InvalidKey",
        ),
        (
            "relay.key",
            format!("{}\n", PeerKey::of(&relay)),
            none.clone(),
            "key_file",
            "InvalidKey",
        ),
        (
            "relay.key",
            client_line.clone(),
            listed(PeerKey::of(&relay)),
            "key_file",
            "InvalidKey",
        ),
        (
            "relay.key",
            "# none\n".to_owned(),
            none.clone(),
            "keys",
            "TooFew",
        ),
    ] {
        let error = check(key, allowed, keys).await.unwrap_err();
        let expected = format!("`network.own_relay.{field}` ({kind})");
        assert!(error.contains(&expected), "{key}: {error}");
        assert!(
            !error.contains(&at(key)),
            "the path is not printed: {error}"
        );
    }
    assert_ne!(PeerKey::of(&server), PeerKey::of(&relay));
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

#[tokio::test]
async fn the_config_check_reads_the_allowlist_and_the_address_key_it_names() {
    let dir = fixture("named");
    let key = dir.join("server.key");
    crate::identity::Identity::create_new(&key).await.unwrap();
    let allowed = dir.join("allowed.txt");
    let address = dir.join("address.key");
    let path = dir.join("server.ktav");
    let text = format!(
        "target: 127.0.0.1:8080\nkey_file:: {}\nallowlist_path:: {}\npublish_address: encrypted\naddress_key_file:: {}\n",
        key.display(),
        allowed.display(),
        address.display()
    );
    std::fs::write(&path, text).unwrap();
    let check = || config_command(Role::Server, &path, ConfigAction::Check);

    assert_eq!(check().await.unwrap_err(), "could not read allowlist");
    std::fs::write(&allowed, "# comment\nNOTAKEYSENTINEL\n").unwrap();
    assert_eq!(
        check().await.unwrap_err(),
        "invalid allowlist key on line 2"
    );
    std::fs::write(&allowed, "# nobody yet\n").unwrap();
    assert_eq!(
        check().await.unwrap_err(),
        "could not load configured address key"
    );
    crate::identity::Identity::create_new(&address)
        .await
        .unwrap();
    let checked = check().await.unwrap();
    assert!(checked[0].starts_with("ok: "), "{checked:?}");
    assert_eq!(
        checked.len(),
        2,
        "no line about the address key: {checked:?}"
    );

    let client = dir.join("client.ktav");
    let text = format!(
        "server:: d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\nkey_file:: {}\naddress_key_file:: {}\n",
        key.display(),
        dir.join("absent.key").display()
    );
    // A Client takes an address key only together with a network object.
    let text = set_config_network(Role::Client, &text, NetworkChoice::Public).unwrap();
    std::fs::write(&client, text).unwrap();
    let refused = config_command(Role::Client, &client, ConfigAction::Check)
        .await
        .unwrap_err();
    assert_eq!(refused, "could not load configured address key");
    let _ = std::fs::remove_dir_all(&dir);
}
