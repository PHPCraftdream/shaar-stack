//! Edge cases of the in-place editor: explicit roots, awkward values, size and field names.

use super::*;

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
