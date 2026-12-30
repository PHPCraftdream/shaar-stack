#![forbid(unsafe_code)]

//! The unified `shaar` binary (feature `unified`). The first argument selects
//! the role: `shaar server <server arguments ...>` behaves as the Server and
//! `shaar client <client arguments ...>` as the Client, each with the role
//! word removed and `shaar server` / `shaar client` as the displayed program
//! name. Without a role — or with an unknown one — only the short role-scoped
//! usage is printed. The legacy `shaar-server` and `shaar-client` programs
//! are untouched.

use std::{
    ffi::OsString,
    io::{self, Write as _},
    process::ExitCode,
};

/// First argument that selects the Server role.
const SERVER_ROLE: &str = "server";

/// First argument that selects the Client role.
const CLIENT_ROLE: &str = "client";

/// Display name of the Server role under this binary.
const SERVER_PROGRAM: &str = "shaar server";

/// Display name of the Client role under this binary.
const CLIENT_PROGRAM: &str = "shaar client";

/// The short usage of the unified binary, shown for `shaar --help` and for
/// every invocation that names no role or an unknown one.
const USAGE: &str = "\
Sha'ar: one binary, two roles

usage: shaar <role> [<role arguments>...]

roles:
  server  publish an address, admit clients, forward to one TCP service
  client  reach a Server by its key and forward a local TCP port to it

run `shaar <role> --help` for the help of a role";

/// The role word (the program name, `args[0]`, is skipped).
#[derive(Debug)]
enum Role {
    Server,
    Client,
    /// `shaar --help`, `shaar -h` or `shaar help`.
    Help,
    /// `shaar --version` or `shaar -V`.
    Version,
    /// No role, or an unknown one: usage and failure, never a Server target.
    Unknown,
}

fn role_of(args: &[OsString]) -> Role {
    match args.get(1).and_then(|first| first.to_str()) {
        Some(first) if first == SERVER_ROLE => Role::Server,
        Some(first) if first == CLIENT_ROLE => Role::Client,
        Some("help" | "--help" | "-h") => Role::Help,
        Some("--version" | "-V") => Role::Version,
        _ => Role::Unknown,
    }
}

/// The arguments of the role: the display name replaces `shaar` and the role
/// word, the rest is passed through unchanged.
fn role_args(program: &str, args: &[OsString]) -> Vec<OsString> {
    std::iter::once(OsString::from(program))
        .chain(args.iter().skip(2).cloned())
        .collect()
}

/// The library argv the executable hands to a role's `run_as`: the display
/// name leads (`argv[0] = "shaar server"` / `"shaar client"`), then the role
/// arguments. `main` and the tests share this one transformation.
fn dispatch_args(program: &'static str, args: &[OsString]) -> Vec<OsString> {
    role_args(program, args)
}

/// What `main` would do with this argv: the shared dispatch entry that both
/// `main` and the tests call.
#[derive(Debug)]
enum Dispatch {
    Server(Vec<OsString>),
    Client(Vec<String>),
    Help,
    Version,
    Unknown,
}

/// Purely routes the argv (including `argv[0]`) to a dispatch decision,
/// performing the role match and the argument transformations.
fn route(args: &[OsString]) -> Dispatch {
    match role_of(args) {
        Role::Server => Dispatch::Server(dispatch_args(SERVER_PROGRAM, args)),
        Role::Client => Dispatch::Client(
            dispatch_args(CLIENT_PROGRAM, args)
                .into_iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect(),
        ),
        Role::Help => Dispatch::Help,
        Role::Version => Dispatch::Version,
        Role::Unknown => Dispatch::Unknown,
    }
}

/// Writes a product stdout line atomically with respect to other writers.
fn stdout_line(text: &str) -> io::Result<()> {
    writeln!(io::stdout().lock(), "{text}")
}

/// Product stderr is best-effort; a closed diagnostic pipe must not panic.
fn stderr_text(text: &str) {
    let _ = io::stderr().lock().write_all(text.as_bytes());
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    match route(&args) {
        Dispatch::Server(args) => shaar_server::run_as(SERVER_PROGRAM, args).await,
        Dispatch::Client(args) => shaar_client::run_as(CLIENT_PROGRAM, args).await,
        Dispatch::Help => {
            if stdout_line(USAGE).is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Dispatch::Version => {
            if stdout_line(&format!("shaar {}", env!("CARGO_PKG_VERSION"))).is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Dispatch::Unknown => {
            stderr_text(&format!("{USAGE}\n"));
            ExitCode::FAILURE
        }
    }
}

#[cfg(all(test, feature = "unified"))]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<OsString> {
        std::iter::once("shaar")
            .chain(items.iter().copied())
            .map(OsString::from)
            .collect()
    }

    #[test]
    fn dispatch_selects_the_roles() {
        assert!(matches!(role_of(&args(&["server", "init"])), Role::Server));
        assert!(matches!(
            role_of(&args(&["client", "init", "abc"])),
            Role::Client
        ));
    }

    #[test]
    fn role_args_drop_the_role_word() {
        assert_eq!(
            role_args(SERVER_PROGRAM, &args(&["server", "init", "--private"])),
            vec![
                OsString::from(SERVER_PROGRAM),
                OsString::from("init"),
                OsString::from("--private"),
            ],
        );
        assert_eq!(
            role_args(CLIENT_PROGRAM, &args(&["client"])),
            vec![OsString::from(CLIENT_PROGRAM)],
        );
    }

    #[test]
    fn transformed_server_arguments_reach_the_server_layer() {
        let transformed = role_args(SERVER_PROGRAM, &args(&["server", "init", "--private"]));
        assert!(shaar_server::is_server_role_invocation(&transformed));
        // Without the role word the arguments no longer name a subcommand.
        assert!(!shaar_server::is_server_role_invocation(&transformed[1..]));
    }

    #[test]
    fn transformed_client_arguments_reach_the_client_layer() {
        let transformed: Vec<String> =
            dispatch_args(CLIENT_PROGRAM, &args(&["client", "init", "abc"]))
                .into_iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
        assert_eq!(transformed[1], "init");
        assert!(shaar_client::is_client_role_invocation(&transformed));
        // A real legacy invocation — the positional server key — names no
        // subcommand after `argv[0]`.
        assert!(!shaar_client::is_client_role_invocation(&[
            "shaar-client".to_owned(),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a".to_owned(),
        ]));
    }

    #[test]
    fn no_role_never_dispatches() {
        for arguments in [
            args(&[]),
            args(&["--config", "server.ktav"]),
            args(&["127.0.0.1:9"]),
            args(&["run"]),
        ] {
            assert!(matches!(route(&arguments), Dispatch::Unknown));
        }
    }

    #[test]
    fn unknown_role_never_dispatches() {
        for role in ["clients", "Clients", "CLIENT", "serverx", "srv", ""] {
            assert!(matches!(route(&args(&[role])), Dispatch::Unknown));
        }
    }

    #[test]
    fn top_level_help_and_version_are_theirs() {
        assert!(matches!(route(&args(&["--help"])), Dispatch::Help));
        assert!(matches!(route(&args(&["-h"])), Dispatch::Help));
        assert!(matches!(route(&args(&["help"])), Dispatch::Help));
        assert!(matches!(route(&args(&["--version"])), Dispatch::Version));
        assert!(matches!(route(&args(&["-V"])), Dispatch::Version));
        assert!(USAGE.contains("usage: shaar <role>"));
    }

    #[test]
    fn role_help_names_the_role_qualified_program() {
        // `route` is what `main` runs; the expected program name comes from the word typed,
        // never from the routing result. Help is rendered through `try_get_matches_from`
        // because clap's own `exit()` would end the test process.
        match route(&args(&[SERVER_ROLE, "--help"])) {
            Dispatch::Server(transformed) => {
                let error = shaar_server::server_role_command(SERVER_PROGRAM)
                    .try_get_matches_from(transformed)
                    .expect_err("--help renders help");
                assert_eq!(error.kind(), clap::error::ErrorKind::DisplayHelp);
                assert!(error.to_string().contains("Usage: shaar server"), "{error}");
            }
            other => panic!("`shaar server --help` must route to the Server: {other:?}"),
        }
        match route(&args(&[CLIENT_ROLE, "--help"])) {
            Dispatch::Client(transformed) => {
                let error = shaar_client::client_role_command(CLIENT_PROGRAM)
                    .try_get_matches_from(transformed)
                    .expect_err("--help renders help");
                assert_eq!(error.kind(), clap::error::ErrorKind::DisplayHelp);
                assert!(error.to_string().contains("Usage: shaar client"), "{error}");
            }
            other => panic!("`shaar client --help` must route to the Client: {other:?}"),
        }
    }

    #[test]
    fn shared_commands_parse_in_both_role_trees() {
        let server = shaar_server::server_role_command(SERVER_PROGRAM);
        let client = shaar_client::client_role_command(CLIENT_PROGRAM);
        for (arguments, command) in [
            (vec![SERVER_PROGRAM, "init"], &server),
            (vec![SERVER_PROGRAM, "init", "--encrypt"], &server),
            (vec![SERVER_PROGRAM, "key", "import", "--encrypt"], &server),
            (vec![SERVER_PROGRAM, "address"], &server),
            (vec![SERVER_PROGRAM, "config", "show"], &server),
            (vec![SERVER_PROGRAM, "key", "export"], &server),
            (
                vec![
                    CLIENT_PROGRAM,
                    "init",
                    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                ],
                &client,
            ),
            (vec![CLIENT_PROGRAM, "key", "import", "--encrypt"], &client),
            (
                vec![
                    CLIENT_PROGRAM,
                    "init",
                    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                    "--encrypt",
                ],
                &client,
            ),
            (vec![CLIENT_PROGRAM, "address"], &client),
            (vec![CLIENT_PROGRAM, "config", "show"], &client),
            (vec![CLIENT_PROGRAM, "key", "export"], &client),
        ] {
            command
                .clone()
                .try_get_matches_from(arguments.clone())
                .unwrap_or_else(|error| panic!("{arguments:?}: {error}"));
        }
    }

    #[test]
    fn role_exclusive_commands_are_rejected() {
        // Server-only names under the Client role and Client-only names under
        // the Server role must not parse.
        let server = shaar_server::server_role_command(SERVER_PROGRAM);
        let client = shaar_client::client_role_command(CLIENT_PROGRAM);
        for (arguments, command) in [
            (vec![CLIENT_PROGRAM, "allow", "add"], &client),
            (vec![CLIENT_PROGRAM, "diag"], &client),
            (vec![CLIENT_PROGRAM, "run"], &client),
            (vec![SERVER_PROGRAM, "connect"], &server),
        ] {
            assert!(
                command
                    .clone()
                    .try_get_matches_from(arguments.clone())
                    .is_err(),
                "{arguments:?} unexpectedly parsed",
            );
        }
    }
}
