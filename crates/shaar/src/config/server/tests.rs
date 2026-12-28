use super::*;

fn parse(extra: &str) -> Result<ServerConfig, ConfigError> {
    let text = format!("target: 127.0.0.1:9\n{extra}");
    ServerConfig::from_text(&text, &ServerOverrides::default())
}

#[test]
fn signal_fallback_parses_with_direct_connection_settings() {
    let config = parse("fallback: signal\nconnection: {\n    idle_ms: 9000\n}\n").unwrap();
    assert_eq!(config.fallback(), Fallback::Signal);
    assert_eq!(
        config.connection(),
        crate::ConnectionSettings {
            idle_ms: 9000,
            ..crate::ConnectionSettings::default()
        }
    );
}

#[test]
fn connection_settings_parse_and_reject_bad_integers() {
    let config = parse(concat!(
        "fallback: signal\n",
        "connection: {\n",
        "    check_interval_ms: 3000\n",
        "    path_idle_ms: 7000\n",
        "    idle_ms: 9000\n",
        "}\n",
    ))
    .unwrap();
    assert_eq!(
        config.connection(),
        crate::ConnectionSettings {
            check_interval_ms: 3000,
            path_idle_ms: 7000,
            idle_ms: 9000,
            ..crate::ConnectionSettings::default()
        }
    );

    assert_eq!(
        parse("").unwrap().connection(),
        crate::ConnectionSettings::default()
    );
    assert_eq!(
        parse("connection: { retry_base_ms: 700 }\n")
            .unwrap()
            .connection()
            .retry_base_ms,
        700
    );

    for (value, expected_kind) in [
        ("0", ValidationKind::OutOfRange),
        ("-1", ValidationKind::OutOfRange),
        ("slow", ValidationKind::InvalidInteger),
    ] {
        let error = parse(&format!("connection: {{ max_attempts: {value} }}\n")).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Validation {
                field: "connection.max_attempts",
                kind
            } if kind == expected_kind
        ));
        assert!(error.to_string().contains("connection.max_attempts"));
        assert!(!error.to_string().contains(value));
        assert!(!format!("{error:?}").contains(value));
    }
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
    assert!(
        !config.weight_named(),
        "an absent weight field is the default, not an explicit weight"
    );
    let named = parse("weight: 1\n").unwrap();
    assert_eq!(named.weight(), NonZeroU32::MIN);
    assert!(named.weight_named(), "a named weight 1 is explicit");
}

#[test]
fn a_zero_prefixed_forced_string_weight_stays_a_wrong_shape() {
    // A `::`-forced string with zero-prefixed numeric text is a wrong
    // shape regardless of the magnitude (no allocation, in-range text).
    let error = parse("weight:: 007\n").unwrap_err();
    assert!(matches!(
        error,
        ConfigError::Validation {
            field: "weight",
            kind: ValidationKind::InvalidInteger
        }
    ));
    assert!(error.to_string().contains("weight"));
    assert!(!error.to_string().contains("007"));
}

#[test]
fn weight_presence_tracks_named_values_and_the_default() {
    // Absent: default 1, not named.
    let config = parse("").unwrap();
    assert_eq!(config.weight(), NonZeroU32::MIN);
    assert!(!config.weight_named());
    // Named 1: still weight 1, but explicit.
    let config = parse("weight: 1\n").unwrap();
    assert_eq!(config.weight(), NonZeroU32::MIN);
    assert!(config.weight_named());
    // Named 3: value and presence both carry through validation.
    let config = parse("weight: 3\n").unwrap();
    assert_eq!(config.weight(), NonZeroU32::new(3).unwrap());
    assert!(config.weight_named());
}

#[test]
fn weight_presence_invalid_named_field_names_weight_without_echoing() {
    // A named weight with a wrong-shaped value is refused: the error names
    // the field and never surfaces the input.
    let error = parse("weight: SECRETWEIGHTSHAPE\n").unwrap_err();
    assert!(matches!(
        error,
        ConfigError::Validation {
            field: "weight",
            kind: ValidationKind::InvalidInteger
        }
    ));
    assert!(error.to_string().contains("weight"));
    assert!(!error.to_string().contains("SECRETWEIGHTSHAPE"));
    assert!(!format!("{error:?}").contains("SECRETWEIGHTSHAPE"));
}

#[test]
fn weight_presence_duplicate_is_a_syntax_error_without_echoing_values() {
    let error = parse(concat!(
        "weight: WEIGHTSECRETONE\n",
        "weight: WEIGHTSECRETTWO\n",
    ))
    .unwrap_err();
    assert!(matches!(
        error,
        ConfigError::Parsing {
            kind: "syntax",
            field: None,
            ..
        }
    ));
    // `weight` is unnamed by the duplicate map, so the Display shows only
    // the syntax class, never the field.
    assert!(
        error
            .to_string()
            .contains("configuration parse error (syntax")
    );
    assert!(!error.to_string().contains("WEIGHTSECRETONE"));
    assert!(!format!("{error:?}").contains("WEIGHTSECRETTWO"));
}

#[test]
fn weight_presence_misplaced_nested_field_is_a_schema_error_without_echoing() {
    // A `weight` key nested inside `network` is not a schema field there
    // (`deny_unknown_fields`), so the whole document is refused at the
    // serde level as a schema error that names no field; the scanner only
    // classifies top-level keys, and the error formatter retains numeric
    // location only, so the nested value is never echoed. The helper
    // supplies the top-level target; the value here is distinctive so a
    // leak of either the key or the value is detectable.
    let error = parse("network: { weight: 987654321 }\n").unwrap_err();
    assert!(matches!(
        error,
        ConfigError::Parsing {
            kind: "schema",
            field: None,
            ..
        }
    ));
    assert!(!error.to_string().contains("weight"));
    assert!(!error.to_string().contains("987654321"));
    assert!(!format!("{error:?}").contains("weight"));
    assert!(!format!("{error:?}").contains("987654321"));
}

#[test]
fn program_threads_accepts_the_minimum_and_u32_maximum() {
    let minimum = parse("program_threads: 4\n").unwrap();
    assert_eq!(minimum.program_threads(), NonZeroU32::new(4));
    let maximum = parse("program_threads: 4294967295\n").unwrap();
    assert_eq!(maximum.program_threads(), NonZeroU32::new(u32::MAX));
}

#[test]
fn program_threads_below_minimum_parses_and_overflow_is_out_of_range() {
    // The minimum of four is enforced by the budget transaction, not by the file parser.
    let small = parse("program_threads: 3\n").unwrap();
    assert_eq!(small.program_threads(), NonZeroU32::new(3));
    let error = parse("program_threads: 4294967296\n").unwrap_err();
    assert!(
        matches!(
            error,
            ConfigError::Validation {
                field: "program_threads",
                kind: ValidationKind::OutOfRange
            }
        ),
        "{error}"
    );
    assert!(error.to_string().contains("program_threads"));
}

#[test]
fn program_threads_wrong_shape_is_redacted_and_names_the_field() {
    let error = parse("program_threads: SECRETTHREADS\n").unwrap_err();
    assert!(matches!(
        error,
        ConfigError::Validation {
            field: "program_threads",
            kind: ValidationKind::InvalidInteger
        }
    ));
    assert!(error.to_string().contains("program_threads"));
    assert!(!error.to_string().contains("SECRETTHREADS"));
    assert!(!format!("{error:?}").contains("SECRETTHREADS"));
}

#[test]
fn a_duplicate_program_threads_names_the_static_field_without_echoing_value() {
    let error = parse(concat!(
        "program_threads: THREADSECRETONE\n",
        "program_threads: THREADSECRETTWO\n",
    ))
    .unwrap_err();
    assert!(matches!(
        error,
        ConfigError::Parsing {
            kind: "syntax",
            field: Some("program_threads"),
            ..
        }
    ));
    assert!(error.to_string().contains("program_threads"));
    assert!(!error.to_string().contains("THREADSECRETONE"));
    assert!(!format!("{error:?}").contains("THREADSECRETTWO"));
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
        format!("soft_streams: [{SENTINEL}]\n"),
        format!("slow_bytes_per_second: 999999999999999999{SENTINEL}\n"),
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

#[test]
fn slowdown_fields_are_absent_by_default_and_parse_as_a_pair() {
    let config = parse("").unwrap();
    assert_eq!(config.soft_streams(), None);
    assert_eq!(config.slow_bytes_per_second(), None);
    let config = parse("soft_streams: 2\nslow_bytes_per_second: 4096\n").unwrap();
    assert_eq!(config.soft_streams(), NonZeroU32::new(2));
    assert_eq!(config.slow_bytes_per_second(), NonZeroU64::new(4096));
}

#[test]
fn a_lone_slowdown_field_names_the_missing_partner() {
    let error = parse("soft_streams: 2\n").unwrap_err();
    assert!(
        matches!(
            error,
            ConfigError::Validation {
                field: "slow_bytes_per_second",
                kind: ValidationKind::MissingRequired
            }
        ),
        "{error}"
    );
    assert!(error.to_string().contains("slow_bytes_per_second"));
    let error = parse("slow_bytes_per_second: 4096\n").unwrap_err();
    assert!(
        matches!(
            error,
            ConfigError::Validation {
                field: "soft_streams",
                kind: ValidationKind::MissingRequired
            }
        ),
        "{error}"
    );
    assert!(error.to_string().contains("soft_streams"));
}

#[test]
fn slow_stream_fields_reject_zero_and_overflow() {
    for (extra, field) in [
        (
            "soft_streams: 0\nslow_bytes_per_second: 4096\n",
            "soft_streams",
        ),
        (
            "soft_streams: 2\nslow_bytes_per_second: 0\n",
            "slow_bytes_per_second",
        ),
        // Above `u32::MAX` but within `i64`, so the pinned ktav routes it
        // to the typed `visit_i64`.
        (
            "soft_streams: 4294967296\nslow_bytes_per_second: 4096\n",
            "soft_streams",
        ),
        // Beyond `u64::MAX` for the byte rate: classified by the pre-scan
        // from the raw token, and the error names `slow_bytes_per_second`.
        (
            "soft_streams: 2\nslow_bytes_per_second: 18446744073709551616\n",
            "slow_bytes_per_second",
        ),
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
        let ConfigError::Validation { field: actual, .. } = &error else {
            unreachable!()
        };
        assert_eq!(*actual, field, "{extra:?}: {error}");
        assert!(error.to_string().contains(field), "{error}");
    }
}

#[test]
fn slow_bytes_per_second_accepts_the_full_positive_u64_range() {
    // Above `u32::MAX` but exactly representable: the byte rate is not
    // bounded by the u32 fields.
    let config = parse("soft_streams: 2\nslow_bytes_per_second: 4294967296\n").unwrap();
    assert_eq!(config.soft_streams(), NonZeroU32::new(2));
    assert_eq!(config.slow_bytes_per_second(), NonZeroU64::new(4294967296));
    // Exactly `u64::MAX` is accepted to the exact `NonZeroU64` value.
    let config = parse("soft_streams: 2\nslow_bytes_per_second: 18446744073709551615\n").unwrap();
    assert_eq!(config.slow_bytes_per_second(), NonZeroU64::new(u64::MAX));
    // `i64::MAX + 1`: a 19-digit bare token above `i64::MAX` that
    // `ktav::thin` also emits as `Str`.
    let config = parse("soft_streams: 2\nslow_bytes_per_second: 9223372036854775808\n").unwrap();
    assert_eq!(
        config.slow_bytes_per_second(),
        NonZeroU64::new(9223372036854775808)
    );
}

#[test]
fn slow_stream_fields_reject_wrong_shapes() {
    for (extra, field) in [
        (
            "soft_streams: true\nslow_bytes_per_second: 4096\n",
            "soft_streams",
        ),
        (
            "soft_streams: 2\nslow_bytes_per_second: many\n",
            "slow_bytes_per_second",
        ),
        (
            "soft_streams: 2\nslow_bytes_per_second: 4.5\n",
            "slow_bytes_per_second",
        ),
        (
            "soft_streams: 2\nslow_bytes_per_second: [1]\n",
            "slow_bytes_per_second",
        ),
        // Quoted text is never an integer scalar.
        (
            "soft_streams: 2\nslow_bytes_per_second: \"4096\"\n",
            "slow_bytes_per_second",
        ),
    ] {
        let error = parse(extra).unwrap_err();
        assert!(
            matches!(
                error,
                ConfigError::Validation {
                    kind: ValidationKind::InvalidInteger,
                    ..
                }
            ),
            "{extra:?}: {error}"
        );
        let ConfigError::Validation { field: actual, .. } = &error else {
            unreachable!()
        };
        assert_eq!(*actual, field, "{extra:?}: {error}");
        assert!(error.to_string().contains(field), "{error}");
    }
}

#[test]
fn a_duplicated_slowdown_field_is_rejected_without_echoing_its_value() {
    let error = parse(concat!(
        "soft_streams: 2\n",
        "slow_bytes_per_second: 4096\n",
        "slow_bytes_per_second: 4096\n",
    ))
    .unwrap_err();
    assert!(
        !error.to_string().contains("4096") && !format!("{error:?}").contains("4096"),
        "rejected input must not surface in Display or Debug: {error}"
    );
}
