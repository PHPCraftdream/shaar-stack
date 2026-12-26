mod cases {
    use super::super::*;

    fn text(value: &str) -> Zeroizing<String> {
        Zeroizing::new(value.to_owned())
    }

    fn sources(parameter: Option<&str>) -> PasswordSources {
        PasswordSources {
            parameter: parameter.map(text),
            file: None,
        }
    }

    /// Runs `resolve` with the given outside answers and reports which sources were asked.
    fn run(
        sources: &PasswordSources,
        env: Option<&str>,
        stdin: Option<&str>,
        terminal: Option<&str>,
    ) -> (Result<String, IdentityError>, Vec<&'static str>) {
        let asked = std::cell::RefCell::new(Vec::new());
        let result = resolve(
            sources,
            PASSWORD_ENV,
            &|name| {
                assert_eq!(name, PASSWORD_ENV);
                asked.borrow_mut().push("env");
                env.map(str::to_owned)
            },
            &mut || {
                asked.borrow_mut().push("stdin");
                Ok(stdin.map(text))
            },
            false,
            &mut || {
                asked.borrow_mut().push("terminal");
                terminal.map(text)
            },
        );
        (
            result.map(|password| password.to_string()),
            asked.into_inner(),
        )
    }

    #[test]
    fn the_parameter_wins_and_nothing_else_is_asked() {
        let (password, asked) = run(
            &sources(Some("param")),
            Some("env"),
            Some("in"),
            Some("tty"),
        );
        assert_eq!(password.unwrap(), "param");
        assert!(asked.is_empty(), "{asked:?}");
    }

    #[test]
    fn the_sources_are_tried_in_the_fixed_order() {
        let (password, asked) = run(&sources(None), Some("env"), Some("in"), Some("tty"));
        assert_eq!((password.unwrap().as_str(), asked), ("env", vec!["env"]));
        let (password, asked) = run(&sources(None), None, Some("in"), Some("tty"));
        assert_eq!(
            (password.unwrap().as_str(), asked),
            ("in", vec!["env", "stdin"])
        );
        let (password, asked) = run(&sources(None), None, None, Some("tty"));
        assert_eq!(
            (password.unwrap().as_str(), asked),
            ("tty", vec!["env", "stdin", "terminal"])
        );
    }

    #[test]
    fn an_empty_answer_is_no_answer_and_with_none_the_password_is_required() {
        let (password, asked) = run(&sources(Some("")), Some(""), Some(""), Some(""));
        assert!(matches!(password, Err(IdentityError::PasswordRequired)));
        assert_eq!(asked, ["env", "stdin", "terminal"]);
        let (password, _) = run(&sources(None), None, None, None);
        assert!(matches!(password, Err(IdentityError::PasswordRequired)));
    }

    #[test]
    fn a_password_file_comes_between_the_environment_and_the_standard_input() {
        let dir = std::env::current_dir()
            .unwrap()
            .join("target/identity-password-fixtures")
            .join(std::process::id().to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("password");
        crate::identity::store::create_private_new_blocking(&path, b"from file\r\n").unwrap();
        let with_file = PasswordSources {
            parameter: None,
            file: Some(path.clone()),
        };
        let (password, asked) = run(&with_file, None, Some("in"), Some("tty"));
        assert_eq!(
            (password.unwrap().as_str(), asked),
            ("from file", vec!["env"])
        );
        let (password, asked) = run(&with_file, Some("env"), Some("in"), None);
        assert_eq!((password.unwrap().as_str(), asked), ("env", vec!["env"]));
        let missing = PasswordSources {
            parameter: None,
            file: Some(dir.join("absent")),
        };
        let (password, _) = run(&missing, None, Some("in"), None);
        assert!(
            matches!(password, Err(IdentityError::Io(_))),
            "a named file that is missing is an error"
        );
        let limit = MAX_PASSWORD as usize;
        for end in ["", "\n", "\r\n"] {
            std::fs::write(&path, format!("{}{end}", "a".repeat(limit))).unwrap();
            let (password, _) = run(&with_file, None, None, None);
            assert_eq!(password.unwrap(), "a".repeat(limit), "{end:?}");
            std::fs::write(&path, format!("{}{end}", "a".repeat(limit + 1))).unwrap();
            let (password, _) = run(&with_file, None, None, None);
            assert!(matches!(password, Err(IdentityError::PasswordTooLong)));
        }
        std::fs::write(&path, vec![b'a'; 2000]).unwrap();
        let (password, _) = run(&with_file, None, None, None);
        assert!(matches!(password, Err(IdentityError::PasswordTooLong)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_password_is_asked_twice_and_two_different_answers_are_refused() {
        let ask = |repeat: Option<&str>, answers: &[&str]| {
            let mut answers = answers.iter();
            let mut asked = 0;
            let result = resolve_asked(
                &sources(None),
                PASSWORD_ENV,
                &|_| None,
                &mut || Ok(None),
                repeat,
                &mut |_| {
                    asked += 1;
                    answers.next().copied().map(text)
                },
            );
            (result.map(|password| password.to_string()), asked)
        };
        let (password, asked) = ask(Some("again"), &["one", "one"]);
        assert_eq!((password.unwrap().as_str(), asked), ("one", 2));
        let (password, asked) = ask(Some("again"), &["one", "two"]);
        assert!(matches!(password, Err(IdentityError::PasswordMismatch)));
        assert_eq!(asked, 2);
        let (password, asked) = ask(None, &["one"]);
        assert_eq!((password.unwrap().as_str(), asked), ("one", 1));
        for answers in [&[][..], &["one"]] {
            let (password, _) = ask(Some("again"), answers);
            assert!(matches!(password, Err(IdentityError::PasswordRequired)));
        }
    }

    #[test]
    fn a_new_password_from_every_source_has_the_same_limit() {
        let limit = seal::MAX_PASSWORD_LEN;
        for length in [limit, limit + 1] {
            let long = "a".repeat(length);
            // Which of the parameter, the environment, the standard input and the terminal answers.
            for source in 0..4 {
                let of = |index: usize| (source == index).then(|| long.clone());
                for confirm in [Some("again"), None] {
                    let result = resolve_asked(
                        &sources(of(0).as_deref()),
                        PASSWORD_ENV,
                        &|_| of(1),
                        &mut || Ok(of(2).map(Zeroizing::new)),
                        confirm,
                        &mut |_| of(3).map(Zeroizing::new),
                    );
                    // An existing password (no confirmation) keeps what it accepted before.
                    if length > limit && confirm.is_some() {
                        assert!(
                            matches!(result, Err(IdentityError::PasswordTooLong)),
                            "source {source}"
                        );
                    } else {
                        assert_eq!(result.unwrap().len(), length, "source {source}");
                    }
                }
            }
        }
    }

    #[test]
    fn new_password_validation_rejects_ambiguous_text_across_sources_but_preserves_old_bytes() {
        let invalid = [
            "\u{feff}pw",
            "a\rb",
            "a\nb",
            " pw",
            "pw ",
            "\u{00a0}pw",
            "pw\u{2003}",
        ];
        for value in invalid {
            for source in 0..4 {
                let supplied = (source == 0).then(|| value.to_owned());
                let result = resolve_asked(
                    &sources(supplied.as_deref()),
                    PASSWORD_ENV,
                    &|_| (source == 1).then(|| value.to_owned()),
                    &mut || Ok((source == 2).then(|| text(value))),
                    Some("repeat"),
                    &mut |_| (source == 3).then(|| text(value)),
                );
                assert!(
                    matches!(result, Err(IdentityError::InvalidNewPassword)),
                    "{value:?}, source {source}"
                );
                let old = resolve_asked(
                    &sources((source == 0).then_some(value)),
                    PASSWORD_ENV,
                    &|_| (source == 1).then(|| value.to_owned()),
                    &mut || Ok((source == 2).then(|| text(value))),
                    None,
                    &mut |_| (source == 3).then(|| text(value)),
                )
                .unwrap();
                assert_eq!(*old, value, "old bytes, source {source}");
            }
        }
        for value in ["two words", "inside\u{2003}space"] {
            assert!(validate_new_password(value).is_ok(), "{value:?}");
        }
    }

    #[test]
    fn password_file_reports_utf16_and_insecure_permissions() {
        let dir = std::env::current_dir()
            .unwrap()
            .join("target/identity-password-utf16-fixture")
            .join(std::process::id().to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("password");
        crate::identity::store::create_private_new_blocking(&path, &[0xff, 0xfe, b'p', 0]).unwrap();
        let file_sources = PasswordSources {
            parameter: None,
            file: Some(path.clone()),
        };
        assert!(matches!(
            resolve(
                &file_sources,
                PASSWORD_ENV,
                &|_| None,
                &mut || Ok(None),
                false,
                &mut || None
            ),
            Err(IdentityError::PasswordFileInvalidUtf8)
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(&path, b"pw").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                resolve(
                    &file_sources,
                    PASSWORD_ENV,
                    &|_| None,
                    &mut || Ok(None),
                    false,
                    &mut || None
                ),
                Err(IdentityError::PasswordFileInsecurePermissions)
            ));
        }
        for error in [
            IdentityError::PasswordFileInvalidUtf8,
            IdentityError::PasswordFileInsecurePermissions,
        ] {
            assert!(key_load_message(&error).contains(&error.to_string()));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn password_file_new_password_policy_rejects_ambiguous_text_and_keeps_interior_space() {
        let dir = std::env::current_dir()
            .unwrap()
            .join("target/identity-password-policy-fixtures")
            .join(std::process::id().to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("new-password-policy");
        let file_sources = PasswordSources {
            parameter: None,
            file: Some(path.clone()),
        };
        for value in ["\u{feff}pw", "a\rb", "a\nb", " pw", "pw "] {
            crate::identity::store::create_private_new_blocking(
                &path,
                format!("{value}\r\n").as_bytes(),
            )
            .unwrap();
            let resolve_file = |repeat| {
                resolve_asked(
                    &file_sources,
                    PASSWORD_ENV,
                    &|_| None,
                    &mut || Ok(None),
                    repeat,
                    &mut |_| None,
                )
            };
            assert!(
                matches!(
                    resolve_file(Some("repeat")),
                    Err(IdentityError::InvalidNewPassword)
                ),
                "{value:?}"
            );
            assert_eq!(*resolve_file(None).unwrap(), value, "{value:?}");
            std::fs::remove_file(&path).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn password_file_trims_only_one_trailing_line_ending() {
        let dir = std::env::current_dir()
            .unwrap()
            .join("target/identity-password-line-end-fixtures")
            .join(std::process::id().to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("password");
        let file_sources = PasswordSources {
            parameter: None,
            file: Some(path.clone()),
        };
        for (input, new_is_invalid) in [
            ("pw\n\n", true),
            ("pw\r\r\n", true),
            ("pw\r\r", true),
            ("pw\r\n", false),
            ("pw\n", false),
            ("pw\r", false),
            ("pw", false),
        ] {
            crate::identity::store::create_private_new_blocking(&path, input.as_bytes()).unwrap();
            let new = resolve_asked(
                &file_sources,
                PASSWORD_ENV,
                &|_| None,
                &mut || Ok(None),
                Some("repeat"),
                &mut |_| None,
            );
            if new_is_invalid {
                assert!(
                    matches!(new, Err(IdentityError::InvalidNewPassword)),
                    "{input:?}"
                );
            } else {
                assert_eq!(*new.unwrap(), "pw", "{input:?}");
            }
            let existing = resolve_asked(
                &file_sources,
                PASSWORD_ENV,
                &|_| None,
                &mut || Ok(None),
                None,
                &mut |_| None,
            );
            assert_eq!(*existing.unwrap(), "pw", "{input:?}");
            std::fs::remove_file(&path).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn standard_input_line_preserves_extra_carriage_return_for_new_password_validation() {
        let line = read_password_line(&b"pw\r\r\n"[..], true).unwrap();
        let new = resolve_asked(
            &sources(None),
            PASSWORD_ENV,
            &|_| None,
            &mut || Ok(line.clone()),
            Some("repeat"),
            &mut |_| None,
        );
        assert!(matches!(new, Err(IdentityError::InvalidNewPassword)));
        let existing = resolve_asked(
            &sources(None),
            PASSWORD_ENV,
            &|_| None,
            &mut || read_password_line(&b"pw\r\r\n"[..], false),
            None,
            &mut |_| None,
        );
        assert_eq!(*existing.unwrap(), "pw");
    }

    #[test]
    fn key_load_message_explains_invalid_new_passwords_but_hides_other_key_details() {
        assert_eq!(
            crate::identity::key_load_message(&IdentityError::InvalidNewPassword),
            "could not load configured identity key: new password must not start with a BOM, \
             contain line breaks, or have leading or trailing whitespace"
        );
        assert_eq!(
            crate::identity::key_load_message(&IdentityError::InvalidKeyText),
            "could not load configured identity key"
        );
    }

    #[test]
    fn the_debug_form_does_not_show_the_parameter() {
        let shown = format!("{:?}", sources(Some("hunter2")));
        assert!(!shown.contains("hunter2"), "{shown}");
    }

    #[test]
    fn a_standard_input_line_at_the_limit_works_and_a_longer_one_is_refused() {
        let limit = MAX_PASSWORD as usize;
        for end in ["", "\n", "\r\n"] {
            let exact = format!("{}{end}", "a".repeat(limit));
            let line = read_password_line(exact.as_bytes(), false)
                .unwrap()
                .unwrap();
            assert_eq!(*line, "a".repeat(limit), "{end:?}");
            for longer in [limit + 1, limit + 2, limit + 100] {
                let input = format!("{}{end}", "a".repeat(longer));
                assert!(
                    matches!(
                        read_password_line(input.as_bytes(), false),
                        Err(IdentityError::PasswordTooLong)
                    ),
                    "{longer} {end:?}"
                );
            }
        }
        // A cut inside a two-byte character is still "too long", not "no answer".
        let split = format!("a{}", "\u{e9}".repeat(limit));
        assert!(matches!(
            read_password_line(split.as_bytes(), false),
            Err(IdentityError::PasswordTooLong)
        ));
        // Line ends that fill the read do not hide what follows them.
        let hidden = format!("{}\r\rmore", "a".repeat(limit));
        assert!(read_password_line(hidden.as_bytes(), false).is_err());
        let first = read_password_line(&b"pw\nrest"[..], false)
            .unwrap()
            .unwrap();
        assert_eq!(*first, "pw");
    }

    #[test]
    fn a_too_long_standard_input_stops_before_the_terminal() {
        let result = resolve(
            &sources(None),
            PASSWORD_ENV,
            &|_| None,
            &mut || Err(IdentityError::PasswordTooLong),
            false,
            &mut || panic!("the terminal must not be asked"),
        );
        assert!(matches!(result, Err(IdentityError::PasswordTooLong)));
    }

    #[test]
    fn line_ends_are_trimmed_from_the_end_only() {
        assert_eq!(*trim_line_end(text("pw\r\n")), "pw");
        assert_eq!(*trim_line_end(text("p\nw\n")), "p\nw");
        assert_eq!(*trim_line_end(text(" pw ")), " pw ");
    }
}
