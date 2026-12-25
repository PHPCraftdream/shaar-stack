//! The `key` commands: carry the Client's key to another device and keep it encrypted on disk
//! (leaves KEY-1 and KEY-2). An export is an encrypted key file; the unencrypted text is the key
//! itself and is made only with `--plain`. An import reads either from a file or the standard
//! input, never from an argument. A password comes from `--password`, `SHAAR_KEY_PASSWORD`,
//! `--password-file`, the standard input or the terminal, in that order.

use std::fmt;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use shaar::identity::{
    DEFAULT_KEY_COST, ImportForm, KeyCost, NEW_PASSWORD_ENV, PasswordSources, change_key_password,
    decrypt_key, encrypt_key, export_key, import_address_key, import_key_export,
    obtain_new_password, obtain_password, read_key_export, read_key_text, refuse_key_text_path,
};

/// The cost options of `key encrypt` and `key password`; `None` keeps the default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CostArgs {
    pub(crate) memory_kib: Option<u32>,
    pub(crate) passes: Option<u32>,
}

impl CostArgs {
    fn cost(self) -> KeyCost {
        KeyCost {
            memory_kib: self.memory_kib.unwrap_or(DEFAULT_KEY_COST.memory_kib),
            passes: self.passes.unwrap_or(DEFAULT_KEY_COST.passes),
            lanes: DEFAULT_KEY_COST.lanes,
        }
    }
}

/// The password of an encrypted key file as the command line gave it, held wiped on drop.
#[derive(Clone, Default)]
pub(crate) struct PasswordArgs(PasswordSources);

impl PasswordArgs {
    pub(crate) fn new(password: Option<String>, file: Option<PathBuf>) -> Self {
        Self(PasswordSources::new(password, file))
    }

    pub(super) fn sources(&self) -> PasswordSources {
        self.0.clone()
    }
}

impl PartialEq for PasswordArgs {
    fn eq(&self, other: &Self) -> bool {
        fn parameter(args: &PasswordArgs) -> Option<&str> {
            args.0.parameter.as_ref().map(|text| text.as_str())
        }
        parameter(self) == parameter(other) && self.0.file == other.0.file
    }
}

impl Eq for PasswordArgs {}

// A password given as an argument is a secret: the debug form never shows it.
impl fmt::Debug for PasswordArgs {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("PasswordArgs")
            .field("password", &self.0.parameter.as_ref().map(|_| "<redacted>"))
            .field("file", &self.0.file)
            .finish()
    }
}

/// What `key` does with the key file.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyCommand {
    Export {
        out: Option<PathBuf>,
        plain: bool,
        passwords: PasswordArgs,
    },
    Import {
        from: Option<PathBuf>,
        form: ImportForm,
        passwords: PasswordArgs,
    },
    Public,
    Encrypt {
        cost: CostArgs,
        passwords: PasswordArgs,
    },
    Decrypt {
        passwords: PasswordArgs,
    },
    Password {
        cost: CostArgs,
        passwords: PasswordArgs,
        new_password: PasswordArgs,
    },
}

/// The `--encrypt` flag of `init` and `key import`.
pub(super) fn encrypt_arg() -> Arg {
    Arg::new("encrypt")
        .long("encrypt")
        .action(ArgAction::SetTrue)
        .help("Create the key file already encrypted; the password is asked as by `key encrypt`, but --password is refused")
}

/// The password sources of `--encrypt`, `None` without the flag. A password given as an argument
/// is refused.
pub(super) fn encrypt_of(args: &ArgMatches) -> Result<Option<PasswordArgs>, String> {
    if !args.get_flag("encrypt") {
        return Ok(None);
    }
    if args.get_one::<String>("password").is_some() {
        return Err(
            "--encrypt never takes the password from an argument: use SHAAR_KEY_PASSWORD, --password-file, the standard input or the terminal"
                .to_owned(),
        );
    }
    Ok(Some(PasswordArgs::new(
        None,
        args.get_one::<PathBuf>("password-file").cloned(),
    )))
}

fn cost_args(command: Command) -> Command {
    command
        .arg(
            Arg::new("memory-kib")
                .long("memory-kib")
                .value_name("KIB")
                .value_parser(value_parser!(u32))
                .help("Argon2id memory in KiB (default 65536, at most 262144)"),
        )
        .arg(
            Arg::new("passes")
                .long("passes")
                .value_name("N")
                .value_parser(value_parser!(u32))
                .help("Argon2id passes (default 3, at most 10)"),
        )
}

pub(super) fn command() -> Command {
    Command::new("key")
        .about("Carry the key to another device, keep it encrypted on disk, show its public key")
        .subcommand_required(true)
        .subcommand(
            Command::new("export")
                .about("Export this IDENTITY key as an encrypted key file (with --plain, as unencrypted text); not interchangeable with an address-key text")
                .arg(
                    Arg::new("out")
                        .long("out")
                        .value_name("FILE")
                        .value_parser(value_parser!(PathBuf))
                        .help("Write the export to this new file (never overwritten)"),
                )
                .arg(
                    Arg::new("plain")
                        .long("plain")
                        .action(ArgAction::SetTrue)
                        .help("Do not encrypt: the text is the key itself, printed without --out"),
                ),
        )
        .subcommand(
            Command::new("import")
                .about("Create the key file from an identity export made by `key export`, encrypted or plain; address-key texts are a different kind and are refused")
                .arg(
                    Arg::new("from")
                        .long("from")
                        .value_name("FILE")
                        .value_parser(value_parser!(PathBuf))
                        .help("Read the export from this file (default: the standard input)"),
                )
                .arg(encrypt_arg())
                .arg(
                    Arg::new("plain")
                        .long("plain")
                        .action(ArgAction::SetTrue)
                        .conflicts_with("encrypt")
                        .help("Create an unencrypted key file, also from an encrypted export"),
                ),
        )
        .subcommand(Command::new("public").about("Print the public key of the key"))
        .subcommand(cost_args(Command::new("encrypt").about(
            "Encrypt the key file under a password (asked twice on a terminal)",
        )))
        .subcommand(Command::new("decrypt").about("Make the encrypted key file plain again"))
        .subcommand(cost_args(
            Command::new("password")
                .about("Change the password of the encrypted key file")
                .arg(
                    Arg::new("new-password")
                        .long("new-password")
                        .value_name("PASSWORD")
                        .help("The new password; visible in process lists, so the weakest form"),
                )
                .arg(
                    Arg::new("new-password-file")
                        .long("new-password-file")
                        .value_name("FILE")
                        .value_parser(value_parser!(PathBuf))
                        .help("File with the new password (owner-only); or SHAAR_NEW_KEY_PASSWORD"),
                ),
        ))
}

/// The command a `key` invocation names (`sub` is the matches of `key` itself).
pub(super) fn parse(sub: &ArgMatches) -> Result<KeyCommand, String> {
    let (what, args) = sub.subcommand().expect("a subcommand is required");
    let cost = || CostArgs {
        memory_kib: args.get_one::<u32>("memory-kib").copied(),
        passes: args.get_one::<u32>("passes").copied(),
    };
    let passwords = PasswordArgs::new(
        args.get_one::<String>("password").cloned(),
        args.get_one::<PathBuf>("password-file").cloned(),
    );
    Ok(match what {
        "export" => KeyCommand::Export {
            out: args.get_one::<PathBuf>("out").cloned(),
            plain: args.get_flag("plain"),
            passwords,
        },
        "import" => KeyCommand::Import {
            from: args.get_one::<PathBuf>("from").cloned(),
            form: if encrypt_of(args)?.is_some() {
                ImportForm::Encrypted
            } else if args.get_flag("plain") {
                ImportForm::Plain
            } else {
                ImportForm::AsExported
            },
            passwords,
        },
        "encrypt" => KeyCommand::Encrypt {
            cost: cost(),
            passwords,
        },
        "decrypt" => KeyCommand::Decrypt { passwords },
        "password" => KeyCommand::Password {
            cost: cost(),
            passwords,
            new_password: PasswordArgs::new(
                args.get_one::<String>("new-password").cloned(),
                args.get_one::<PathBuf>("new-password-file").cloned(),
            ),
        },
        _ => KeyCommand::Public,
    })
}

/// The key text from `from` or the standard input, prompting on a terminal.
async fn read_text(from: Option<PathBuf>) -> Result<impl std::ops::Deref<Target = String>, String> {
    let terminal = from.is_none() && std::io::stdin().is_terminal();
    if terminal {
        eprintln!("paste the key text and press Enter:");
    }
    read_key_text(from, terminal).await
}

/// `address-key import`.
pub(super) fn address_import_command() -> Command {
    Command::new("import")
        .about("Create an address key file from the text made by the Server's `address-key export`")
        .arg(
            Arg::new("path")
                .value_name("PATH")
                .value_parser(value_parser!(PathBuf))
                .required(true)
                .help("The new address key file (never overwritten)"),
        )
        .arg(
            Arg::new("from")
                .long("from")
                .value_name("FILE")
                .value_parser(value_parser!(PathBuf))
                .help("Read the text from this file (default: the standard input)"),
        )
}

pub(super) async fn import_address(
    key_file: &Path,
    from: Option<PathBuf>,
) -> Result<Vec<String>, String> {
    // Before the standard input is read or prompted for.
    refuse_key_text_path(key_file)?;
    import_address_key(key_file, &read_text(from).await?).await
}

/// Runs a `key` command on the key file; `Public` is answered by the caller, which prints the
/// same lines as `address`.
pub(super) async fn run(key_file: &Path, command: KeyCommand) -> Result<Vec<String>, String> {
    let password_error = |error: shaar::identity::IdentityError| format!("password: {error}");
    match command {
        KeyCommand::Export {
            out,
            plain,
            passwords,
        } => export_key(key_file, out.as_deref(), plain, passwords.sources()).await,
        KeyCommand::Import {
            from,
            form,
            passwords,
        } => {
            let terminal = from.is_none() && std::io::stdin().is_terminal();
            if terminal {
                eprintln!("paste the key text and press Enter:");
            }
            let export = read_key_export(from, terminal).await?;
            import_key_export(key_file, &export, form, passwords.sources()).await
        }
        KeyCommand::Encrypt { cost, passwords } => {
            let password = obtain_new_password(
                passwords.sources(),
                shaar::identity::PASSWORD_ENV,
                "New key password: ",
            )
            .await
            .map_err(password_error)?;
            encrypt_key(key_file, &password, cost.cost()).await
        }
        KeyCommand::Decrypt { passwords } => {
            let password = obtain_password(passwords.sources(), "Key password: ")
                .await
                .map_err(password_error)?;
            decrypt_key(key_file, &password).await
        }
        KeyCommand::Password {
            cost,
            passwords,
            new_password,
        } => {
            let old = obtain_password(passwords.sources(), "Current key password: ")
                .await
                .map_err(password_error)?;
            let new = obtain_new_password(
                new_password.sources(),
                NEW_PASSWORD_ENV,
                "New key password: ",
            )
            .await
            .map_err(password_error)?;
            change_key_password(key_file, &old, &new, cost.cost()).await
        }
        KeyCommand::Public => Err("`key public` has no file operation".to_owned()),
    }
}

const ROOT_VALUE_FLAGS: [&[u8]; 2] = [b"--password", b"--password-file"];

const KEY_LEVEL_VALUE_FLAGS: [&[u8]; 4] =
    [b"--password", b"--password-file", b"--config", b"--dir"];

fn value_flag(arg: &std::ffi::OsStr, flag: &[u8]) -> Option<bool> {
    let bytes = arg.as_encoded_bytes();
    if bytes == flag {
        return Some(true);
    }
    if bytes.len() > flag.len() && bytes[..flag.len()] == *flag && bytes[flag.len()] == b'=' {
        return Some(false);
    }
    None
}

// Keep a rejected key-text operand out of clap's rendered error.
pub(super) fn secret_operand_command<T: AsRef<std::ffi::OsStr>>(
    args: &[T],
) -> Option<&'static str> {
    let mut index = 1;
    while let Some(arg) = args.get(index) {
        let arg = arg.as_ref();
        let address = arg == std::ffi::OsStr::new("address-key");
        if address || arg == std::ffi::OsStr::new("key") {
            index += 1;
            while let Some(flag) = args.get(index) {
                let flag = flag.as_ref();
                if flag == std::ffi::OsStr::new("import") {
                    return Some(if address {
                        "address-key import"
                    } else {
                        "import"
                    });
                }
                if flag == std::ffi::OsStr::new("export") {
                    return Some("export");
                }
                index += match KEY_LEVEL_VALUE_FLAGS
                    .iter()
                    .find_map(|name| value_flag(flag, name))
                {
                    Some(true) => 2,
                    Some(false) => 1,
                    None => return None,
                };
            }
            return None;
        }
        index += match ROOT_VALUE_FLAGS
            .iter()
            .find_map(|name| value_flag(arg, name))
        {
            Some(true) => 2,
            Some(false) => 1,
            None => return None,
        };
    }
    None
}

/// Whether `--encrypt`, with or without a value, is among the arguments.
pub(super) fn names_encrypt<T: AsRef<std::ffi::OsStr>>(args: &[T]) -> bool {
    args.iter()
        .any(|arg| value_flag(arg.as_ref(), b"--encrypt").is_some())
}

// A password typed beside `--encrypt` must not come back in clap's rendered error. Only the
// errors that quote no argument value are kept.
pub(super) fn redact_encrypt_error(named: bool, error: clap::Error) -> clap::Error {
    use clap::error::ErrorKind;
    let quotes_nothing = matches!(
        error.kind(),
        ErrorKind::DisplayHelp
            | ErrorKind::DisplayVersion
            | ErrorKind::MissingRequiredArgument
            | ErrorKind::ArgumentConflict
    );
    if !named || quotes_nothing {
        return error;
    }
    clap::Error::raw(
        error.kind(),
        "the arguments are not shown: --encrypt takes no value and the password is never taken from an argument (see --help)\n",
    )
}

// Keep a rejected key-text operand out of clap's rendered error.
pub(super) fn redact_operand_error(subcommand: Option<&str>, error: clap::Error) -> clap::Error {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    let Some(subcommand) = subcommand else {
        return error;
    };
    let positional = matches!(
        error.get(ContextKind::InvalidArg),
        Some(ContextValue::String(value)) if !value.starts_with('-')
    );
    if error.kind() != ErrorKind::UnknownArgument || !positional {
        return error;
    }
    let hint = match subcommand {
        "address-key import" => {
            concat!(
                "address-key import reads the key text from --from FILE or from the standard input; ",
                "it is never taken from an argument\n"
            )
        }
        "import" => {
            concat!(
                "key import reads the export from --from FILE or from the standard input; ",
                "it is never taken from an argument\n"
            )
        }
        _ => {
            concat!(
                "key export writes to --out FILE (with --plain also to the standard output); ",
                "it is never taken from an argument\n"
            )
        }
    };
    clap::Error::raw(ErrorKind::UnknownArgument, hint)
}
