use super::*;

fn parse(extra: &str) -> Result<ServerConfig, ConfigError> {
    let text = format!("target: 127.0.0.1:9\n{extra}");
    ServerConfig::from_text(&text, &ServerOverrides::default())
}

#[test]
fn publish_address_defaults_to_off_and_accepts_both_modes() {
    assert_eq!(parse("").unwrap().publish_address(), PublishAddress::Off);
    assert_eq!(
        parse("publish_address: off\n").unwrap().publish_address(),
        PublishAddress::Off
    );
    assert_eq!(
        parse("publish_address: plain\n").unwrap().publish_address(),
        PublishAddress::Plain
    );
}

#[test]
fn encrypted_needs_its_key_file_and_names_the_field_when_it_is_missing() {
    let config =
        parse("publish_address: encrypted\naddress_key_file:: /keys/address.key\n").unwrap();
    assert_eq!(config.publish_address(), PublishAddress::Encrypted);
    assert_eq!(
        config.address_key_file(),
        Some(Path::new("/keys/address.key"))
    );
    let error = parse("publish_address: encrypted\n").unwrap_err();
    assert!(matches!(
        error,
        ConfigError::Validation {
            field: "address_key_file",
            kind: ValidationKind::MissingRequired
        }
    ));
    assert!(error.to_string().contains("address_key_file"));
    let empty = parse("publish_address: encrypted\naddress_key_file: \n").unwrap_err();
    assert!(matches!(
        empty,
        ConfigError::Validation {
            field: "address_key_file",
            ..
        }
    ));
}

#[test]
fn a_key_file_without_encrypted_publication_is_not_applicable() {
    for mode in ["", "publish_address: off\n", "publish_address: plain\n"] {
        let error = parse(&format!("{mode}address_key_file:: /keys/address.key\n")).unwrap_err();
        assert!(
            matches!(
                error,
                ConfigError::Validation {
                    field: "address_key_file",
                    kind: ValidationKind::NotApplicable
                }
            ),
            "{mode:?}: {error}"
        );
    }
    assert_eq!(parse("").unwrap().address_key_file(), None);
    assert_eq!(
        parse("publish_address: plain\n")
            .unwrap()
            .address_key_file(),
        None
    );
}

#[test]
fn unknown_values_and_bad_syntax_are_rejected_without_echoing_input() {
    for value in ["Plain", "bogus"] {
        let error = parse(&format!("publish_address: {value}\n")).unwrap_err();
        assert!(
            matches!(
                error,
                ConfigError::Validation {
                    field: "publish_address",
                    kind: ValidationKind::InvalidEnum
                }
            ),
            "{value:?}: {error}"
        );
        assert!(!error.to_string().contains("Plain"));
    }
    assert!(matches!(
        parse("publish_address: [\n").unwrap_err(),
        ConfigError::Parsing { .. }
    ));
}

#[test]
fn integer_fields_are_absent_by_default_and_weight_defaults_to_one() {
    let config = parse("").unwrap();
    assert_eq!(config.program_streams(), None);
    assert_eq!(config.program_threads(), None);
    assert_eq!(config.weight(), NonZeroU32::MIN);
    assert_eq!(config.weight().get(), 1);
}

#[test]
fn program_streams_and_program_threads_parse_valid_values() {
    let config = parse("program_streams: 4\nprogram_threads: 2\nweight: 7\n").unwrap();
    assert_eq!(config.program_streams(), NonZeroU32::new(4));
    assert_eq!(config.program_threads(), NonZeroU32::new(2));
    assert_eq!(config.weight().get(), 7);
}

#[test]
fn zero_negative_and_overflow_are_out_of_range() {
    for (extra, field) in [
        ("weight: 0\n", "weight"),
        ("program_streams: -2\n", "program_streams"),
        ("program_threads: 4294967296\n", "program_threads"),
        // Above `u32::MAX` but within `i64`, so the pinned ktav routes
        // it to the typed `visit_i64`.
        ("weight: 5000000000\n", "weight"),
        // `i64::MAX + 1` bare: the pinned ktav reports the token as a
        // text-only event, and the pre-scan classifies its numeric
        // magnitude as out of range either way; it never reaches a typed
        // visitor.
        ("weight: 9223372036854775808\n", "weight"),
    ] {
        let error = parse(extra).unwrap_err();
        assert!(
            matches!(
                error,
                ConfigError::Validation {
                    kind: ValidationKind::OutOfRange,
                    ..
                }
            ),
            "{extra:?}: {error}"
        );
        assert!(error.to_string().contains(field), "{extra:?}: {error}");
    }
}

#[test]
fn nonnumeric_and_wrong_shapes_are_invalid_integers() {
    // A boolean scalar is not an integer.
    assert!(matches!(
        parse("weight: true\n").unwrap_err(),
        ConfigError::Validation {
            field: "weight",
            kind: ValidationKind::InvalidInteger
        }
    ));
    // A quoted string that is not numeric text.
    assert!(matches!(
        parse("program_threads: many\n").unwrap_err(),
        ConfigError::Validation {
            field: "program_threads",
            kind: ValidationKind::InvalidInteger
        }
    ));
    // A compound value is consumed wholesale and classified by shape.
    assert!(matches!(
        parse("program_streams: [1, 2, 3]\n").unwrap_err(),
        ConfigError::Validation {
            field: "program_streams",
            kind: ValidationKind::InvalidInteger
        }
    ));
}

#[test]
fn a_present_null_and_a_float_are_invalid_integers_not_missing() {
    // A present `null` is a wrong-shaped value, not an absent field.
    assert!(matches!(
        parse("program_streams: null\n").unwrap_err(),
        ConfigError::Validation {
            field: "program_streams",
            kind: ValidationKind::InvalidInteger
        }
    ));
    // Any float is a wrong scalar type, even an integral one.
    assert!(matches!(
        parse("weight: 4.0\n").unwrap_err(),
        ConfigError::Validation {
            field: "weight",
            kind: ValidationKind::InvalidInteger
        }
    ));
    assert!(matches!(
        parse("weight: 4.5\n").unwrap_err(),
        ConfigError::Validation {
            field: "weight",
            kind: ValidationKind::InvalidInteger
        }
    ));
    assert!(matches!(
        parse("program_threads: -1.0\n").unwrap_err(),
        ConfigError::Validation {
            field: "program_threads",
            kind: ValidationKind::InvalidInteger
        }
    ));
}

#[test]
fn quoted_and_in_range_forced_strings_are_invalid_but_huge_integers_are_out_of_range() {
    // Quoted text is a wrong shape even when it looks like a number.
    assert!(matches!(
        parse("weight: \"7\"\n").unwrap_err(),
        ConfigError::Validation {
            field: "weight",
            kind: ValidationKind::InvalidInteger
        }
    ));
    // A `::`-forced string value with ordinary numeric text is a wrong
    // shape: the heuristic never accepts an in-range number from a
    // string spelling.
    assert!(matches!(
        parse("weight:: 7\n").unwrap_err(),
        ConfigError::Validation {
            field: "weight",
            kind: ValidationKind::InvalidInteger
        }
    ));
    // A forced string spelling a huge integer literal is NOT valid: the
    // specified heuristic cannot distinguish this from a bare decimal
    // beyond `i64` (ktav's text-only event shows the same text for both
    // spellings), so the accepted policy reports it as out of range.
    assert!(matches!(
        parse("weight:: 9223372036854775808\n").unwrap_err(),
        ConfigError::Validation {
            field: "weight",
            kind: ValidationKind::OutOfRange
        }
    ));
    // An unquoted integer token far beyond `u64` (10^30) is a real
    // integer that is merely too large: out of range, not wrong shape.
    let error = parse("weight: 1000000000000000000000000000000\n").unwrap_err();
    assert!(matches!(
        error,
        ConfigError::Validation {
            field: "weight",
            kind: ValidationKind::OutOfRange
        }
    ));
    assert!(error.to_string().contains("weight"));
}

#[test]
fn rejected_integer_input_never_reaches_display_or_debug() {
    const SENTINEL: &str = "SECRETSENTINEL7f3a";
    for extra in [
        format!("weight: {SENTINEL}\n"),
        format!("program_streams: [{SENTINEL}]\n"),
        format!("program_threads: 99999999999999999999999{SENTINEL}\n"),
    ] {
        let error = parse(&extra).unwrap_err();
        assert!(
            !error.to_string().contains(SENTINEL),
            "rejected input must not surface in Display"
        );
        assert!(
            !format!("{error:?}").contains(SENTINEL),
            "rejected input must not surface in Debug"
        );
    }
    // A rejected parse keeps nothing either: no value text is retained.
    let error = parse(&format!("weight: 3\nprogram_streams: [{SENTINEL}]\n")).unwrap_err();
    assert!(
        !format!("{error:?}").contains(SENTINEL),
        "rejected input must not surface in Debug"
    );
}
