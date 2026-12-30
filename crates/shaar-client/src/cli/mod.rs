//! Subcommands of `shaar-client`: init, address, address-key, connect, config and key.
//!
//! The legacy invocations (`shaar-client`, `shaar-client <server-key> [address]`,
//! `shaar-client --config <path>`) are parsed by the package library entry and stay
//! unchanged; this module only answers when the first argument names a subcommand (or
//! asks for help or the version).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;

use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use shaar::PeerKey;
use shaar::config::{ClientOverrides, load_client};
use shaar::identity::{
    ConfigAction, FileState, NetworkChoice, PasswordSources, Role, config_command,
    default_data_dir, first_run_summary_lines, install_password_sources, load_unlocked_default,
    provision_encrypted, provision_with, role_dir,
};

mod key;

use key::{KeyCommand, PasswordArgs};

/// First arguments that select this module instead of the legacy parser.
const SUBCOMMANDS: [&str; 6] = ["init", "address", "address-key", "connect", "config", "key"];

/// A valid public key that lets the path of a file be read before `server` is set.
const PLACEHOLDER_SERVER: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

/// Whether the arguments belong to the subcommand layer.
pub(crate) fn is_cli_invocation(args: &[String]) -> bool {
    args.get(1).is_some_and(|first| {
        SUBCOMMANDS.contains(&first.as_str())
            || matches!(
                first.as_str(),
                "help" | "--help" | "-h" | "--version" | "-V"
            )
    })
}

/// Where the Client's files are: an explicit configuration file, or the data directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) config: Option<PathBuf>,
    pub(crate) dir: Option<PathBuf>,
}

/// A parsed subcommand.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Invocation {
    Init {
        server: PeerKey,
        address: Option<SocketAddr>,
        dir: Option<PathBuf>,
        private: bool,
        /// `--encrypt`: where the password of the new key file comes from.
        encrypt: Option<PasswordArgs>,
    },
    Address(Place),
    /// `address-key import`: the address key file from the Server's text.
    AddressKeyImport {
        path: PathBuf,
        from: Option<PathBuf>,
    },
    Connect {
        place: Place,
        /// End when a round of attempts finds no path, instead of trying again.
        exit_without_path: bool,
    },
    Config {
        place: Place,
        action: ConfigAction,
    },
    /// `key export` or `key import`; `key public` is `address`.
    Key {
        place: Place,
        command: KeyCommand,
    },
}

fn dir_arg(global: bool) -> Arg {
    Arg::new("dir")
        .long("dir")
        .value_name("DIR")
        .value_parser(value_parser!(PathBuf))
        .global(global)
        .help("Data directory (default: the per-user data directory)")
}

fn place_args(command: Command, global: bool) -> Command {
    command
        .arg(
            Arg::new("config")
                .long("config")
                .value_name("PATH")
                .value_parser(value_parser!(PathBuf))
                .conflicts_with("dir")
                .global(global)
                .help("Configuration file to use"),
        )
        .arg(dir_arg(global))
}

/// The same command tree under another display name, for the unified `shaar`
/// binary; the legacy name stays the default.
pub(crate) fn command_named(program: &'static str) -> Command {
    Command::new(program)
        .version(env!("CARGO_PKG_VERSION"))
        .about("Sha'ar Client: reach a Server by its key and forward a local TCP port to it")
        .arg(
            Arg::new("password")
                .long("password")
                .value_name("PASSWORD")
                .global(true)
                .help("Password of an encrypted key file; visible in process lists, so the weakest form (see also SHAAR_KEY_PASSWORD, --password-file, the standard input and the terminal)"),
        )
        .arg(
            Arg::new("password-file")
                .long("password-file")
                .value_name("FILE")
                .value_parser(value_parser!(PathBuf))
                .global(true)
                .help("File with the password of an encrypted key file (owner-only rights)"),
        )
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("init")
                .about("Create the key and the configuration for one Server")
                .arg(
                    Arg::new("server")
                        .value_name("SERVER_KEY")
                        .required(true)
                        .help("The Server's address: its public key, 64 hexadecimal characters"),
                )
                .arg(
                    Arg::new("address")
                        .long("address")
                        .value_name("IP:PORT")
                        .help("The Server's reachable address (required with --private)"),
                )
                .arg(dir_arg(false))
                .arg(
                    Arg::new("private")
                        .long("private")
                        .action(ArgAction::SetTrue)
                        .help("Write a direct-only configuration without public networks"),
                )
                .arg(key::encrypt_arg()),
        )
        .subcommand(place_args(
            Command::new("address").about("Print this Client's key for the Server's allowlist"),
            false,
        ))
        .subcommand(
            Command::new("address-key")
                .about("Manage the key that opens a sealed published address")
                .subcommand_required(true)
                .subcommand(key::address_import_command()),
        )
        .subcommand(place_args(
            Command::new("connect")
                .about("Connect and forward the local port to the Server")
                .arg(
                    Arg::new("exit-without-path")
                        .long("exit-without-path")
                        .action(ArgAction::SetTrue)
                        .help("Exit when no path is found, instead of trying again (for scripts)"),
                ),
            false,
        ))
        .subcommand(place_args(
            Command::new("config")
                .about("Show, check or edit the configuration file")
                .subcommand_required(true)
                .subcommand(Command::new("show").about("Print the file"))
                .subcommand(Command::new("check").about("Validate the file and the files it names"))
                .subcommand(
                    Command::new("set")
                        .about("Set a top-level key")
                        .arg(Arg::new("key").required(true))
                        .arg(Arg::new("value").required(true)),
                )
                .subcommand(
                    Command::new("unset")
                        .about("Remove a top-level key")
                        .arg(Arg::new("key").required(true)),
                )
                .subcommand(
                    Command::new("network")
                        .about("Switch between public networks and direct-only")
                        .arg(
                            Arg::new("choice")
                                .required(true)
                                .value_parser(["public", "private"]),
                        ),
                ),
            true,
        ))
        .subcommand(place_args(key::command(), true))
}

fn place_of(matches: &ArgMatches) -> Place {
    Place {
        config: matches.get_one::<PathBuf>("config").cloned(),
        dir: matches.get_one::<PathBuf>("dir").cloned(),
    }
}

/// Why the arguments were refused.
#[derive(Debug)]
pub(crate) enum ParseError {
    /// clap's own message (usage, help, version).
    Clap(clap::Error),
    /// A value that clap accepted as text but the product refuses.
    Value(String),
}

/// The legacy name, for the tests of this module.
#[cfg(test)]
pub(crate) fn parse(args: impl IntoIterator<Item = String>) -> Result<Invocation, ParseError> {
    parse_named("shaar-client", args)
}

/// Parses the arguments of a subcommand invocation under `program`.
pub(crate) fn parse_named(
    program: &'static str,
    args: impl IntoIterator<Item = String>,
) -> Result<Invocation, ParseError> {
    let args: Vec<String> = args.into_iter().collect();
    let key_operand = key::secret_operand_command(&args);
    let encrypt_named = key::names_encrypt(&args);
    let matches = command_named(program)
        .try_get_matches_from(args)
        .map_err(|error| {
            let error = key::redact_operand_error(key_operand, error);
            ParseError::Clap(key::redact_encrypt_error(encrypt_named, error))
        })?;
    let (name, sub) = matches.subcommand().expect("a subcommand is required");
    Ok(match name {
        "init" => {
            let server = sub.get_one::<String>("server").expect("required");
            let server = PeerKey::from_str(server)
                .map_err(|_| ParseError::Value("the server key is not a public key".to_owned()))?;
            let address = sub
                .get_one::<String>("address")
                .map(|text| SocketAddr::from_str(text))
                .transpose()
                .map_err(|_| ParseError::Value("--address is not an ip:port".to_owned()))?;
            let private = sub.get_flag("private");
            if private && address.is_none() {
                return Err(ParseError::Value(
                    "a direct-only client needs --address <ip:port>".to_owned(),
                ));
            }
            Invocation::Init {
                server,
                address,
                dir: sub.get_one::<PathBuf>("dir").cloned(),
                private,
                encrypt: key::encrypt_of(sub).map_err(ParseError::Value)?,
            }
        }
        "address" => Invocation::Address(place_of(sub)),
        "address-key" => {
            let (_, import) = sub.subcommand().expect("a subcommand is required");
            Invocation::AddressKeyImport {
                path: import
                    .get_one::<PathBuf>("path")
                    .cloned()
                    .expect("path is required"),
                from: import.get_one::<PathBuf>("from").cloned(),
            }
        }
        "connect" => Invocation::Connect {
            place: place_of(sub),
            exit_without_path: sub.get_flag("exit-without-path"),
        },
        "key" => match key::parse(sub).map_err(ParseError::Value)? {
            KeyCommand::Public => Invocation::Address(place_of(sub)),
            command => Invocation::Key {
                place: place_of(sub),
                command,
            },
        },
        _ => {
            let (action, args) = sub.subcommand().expect("a subcommand is required");
            let text = |name: &str| args.get_one::<String>(name).cloned().expect("required");
            let action = match action {
                "show" => ConfigAction::Show,
                "check" => ConfigAction::Check,
                "set" => ConfigAction::Set {
                    key: text("key"),
                    value: text("value"),
                },
                "unset" => ConfigAction::Unset { key: text("key") },
                _ => ConfigAction::Network(if text("choice") == "public" {
                    NetworkChoice::Public
                } else {
                    NetworkChoice::Private
                }),
            };
            Invocation::Config {
                place: place_of(sub),
                action,
            }
        }
    })
}

fn base_dir(dir: &Option<PathBuf>) -> Result<PathBuf, String> {
    match dir {
        Some(dir) => Ok(dir.clone()),
        None => default_data_dir().map_err(|error| format!("data directory: {error}")),
    }
}

/// The configuration file a place names.
pub(crate) fn config_path(place: &Place) -> Result<PathBuf, String> {
    match &place.config {
        Some(path) => Ok(path.clone()),
        None => Ok(role_dir(&base_dir(&place.dir)?, Role::Client).join("client.ktav")),
    }
}

/// The identity key file a place names.
async fn key_file(place: &Place) -> Result<PathBuf, String> {
    match &place.config {
        Some(path) => {
            let over = ClientOverrides {
                server: Some(PLACEHOLDER_SERVER.to_owned()),
                ..ClientOverrides::default()
            };
            let config = load_client(path, &over)
                .await
                .map_err(|error| format!("configuration: {error}"))?;
            Ok(config.key_file().to_path_buf())
        }
        None => Ok(role_dir(&base_dir(&place.dir)?, Role::Client).join("shaar.key")),
    }
}

/// Runs every subcommand except `connect` and returns the lines to print.
pub(crate) async fn execute(
    invocation: Invocation,
    program: &'static str,
) -> Result<Vec<String>, String> {
    match invocation {
        Invocation::Init {
            server,
            address,
            dir,
            private,
            encrypt,
        } => {
            // Asked here and not in `init`, so that a test of `init` never
            // waits at a terminal.
            let choice = if private {
                NetworkChoice::Private
            } else {
                NetworkChoice::interactive_public_async().await
            };
            init(server, address, dir, choice, encrypt, program).await
        }
        Invocation::Address(place) => {
            let identity = load_unlocked_default(key_file(&place).await?, "Key password: ")
                .await
                .map_err(|error| shaar::identity::key_load_message(&error))?;
            Ok(PeerKey::of(&identity).summary_lines().to_vec())
        }
        Invocation::Config { place, action } => {
            config_command(Role::Client, &config_path(&place)?, action).await
        }
        Invocation::AddressKeyImport { path, from } => key::import_address(&path, from).await,
        Invocation::Key { place, command } => key::run(&key_file(&place).await?, command).await,
        Invocation::Connect { .. } => Err("connect is not an administration command".to_owned()),
    }
}

async fn init(
    server: PeerKey,
    address: Option<SocketAddr>,
    dir: Option<PathBuf>,
    choice: NetworkChoice,
    encrypt: Option<PasswordArgs>,
    program: &'static str,
) -> Result<Vec<String>, String> {
    let base = base_dir(&dir)?;
    let address_text = address.map(|address| address.to_string());
    let server_text = server.to_string();
    let (pin, address_pin) = (Some(server_text.as_str()), address_text.as_deref());
    let provisioned = match encrypt {
        Some(passwords) => {
            let sources = passwords.sources();
            provision_encrypted(Role::Client, &base, pin, address_pin, choice, sources).await
        }
        None => provision_with(Role::Client, &base, pin, address_pin, choice).await,
    }
    .map_err(|error| format!("init: {error}"))?;
    let own = PeerKey::of(&provisioned.identity);
    let mut lines =
        first_run_summary_lines(Role::Client, &provisioned.report, &provisioned.identity);
    lines.push(format!(
        "your public key for the server allowlist: public_key={own}"
    ));
    let kept = provisioned.report.config == FileState::Kept;
    // The kept file decides which Server is dialed, not the key of this call.
    let place = Place { config: None, dir };
    let pinned = !kept || pins_server(&config_path(&place)?, &server).await;
    // The commands below name the folder when this call did.
    let folder = place
        .dir
        .as_ref()
        .map_or_else(String::new, |dir| format!(" --dir \"{}\"", dir.display()));
    if !pinned {
        lines.push(format!(
            "the kept configuration does not name this server: run `{program} config set server {server}{folder}` before connecting"
        ));
    } else if kept {
        lines.push(format!("pinned server: public_key={server}"));
    } else {
        lines.push(format!(
            "pinned server: public_key={server} address={}",
            address_text.as_deref().unwrap_or("none")
        ));
    }
    let server_program: &str = if program == "shaar client" {
        "shaar server"
    } else {
        "shaar-server"
    };
    lines.push(
        match (provisioned.report.config, choice == NetworkChoice::Private) {
            (FileState::Kept, _) => {
                "network: unchanged, the existing configuration was kept (the server key and address of this call were not applied)"
                    .to_owned()
            }
            (_, true) => "network: direct-only".to_owned(),
            (_, false) => format!(
                "network: public DHT bootstrap hosts and Yggdrasil peers (switch with `{program} config network private`)"
            ),
        },
    );
    lines.push(format!(
        "on the Server run: {server_program} allow add {own}"
    ));
    if pinned {
        lines.push(format!("then run: {program} connect{folder}"));
    }
    Ok(lines)
}

/// Whether the configuration at `path` can be read and names `server`.
async fn pins_server(path: &Path, server: &PeerKey) -> bool {
    load_client(path, &ClientOverrides::default())
        .await
        .is_ok_and(|config| config.server_key_bytes() == server.as_bytes())
}

/// The password sources the command line names under `program`.
fn password_sources_named(program: &'static str, args: &[String]) -> PasswordSources {
    command_named(program)
        .try_get_matches_from(args)
        .ok()
        .map(|matches| {
            PasswordSources::new(
                matches.get_one::<String>("password").cloned(),
                matches.get_one::<PathBuf>("password-file").cloned(),
            )
        })
        .unwrap_or_default()
}

/// Entry point of the subcommand layer under the display name `program`.
/// `connect` is handed back to `main.rs`.
pub(crate) async fn main_as(program: &'static str, args: Vec<String>) -> ExitCode {
    install_password_sources(password_sources_named(program, &args));
    let invocation = match parse_named(program, args) {
        Ok(invocation) => invocation,
        Err(ParseError::Clap(error)) => {
            // A usage error goes to stderr and keeps its code; help and version are the output.
            let code = u8::try_from(error.exit_code()).unwrap_or(1);
            let lost = error.print().is_err() && !error.use_stderr();
            return if lost {
                ExitCode::FAILURE
            } else {
                ExitCode::from(code)
            };
        }
        Err(ParseError::Value(message)) => {
            crate::report_stderr(format_args!("{program}: {message}"));
            return ExitCode::FAILURE;
        }
    };
    if let Invocation::Connect {
        place,
        exit_without_path,
    } = invocation
    {
        return crate::connect_command(place, exit_without_path, program).await;
    }
    match execute(invocation, program).await {
        Ok(lines) => {
            if crate::write_stdout_lines(lines.iter().map(String::as_str)).is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            crate::report_stderr(format_args!("{program}: {error}"));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests;
