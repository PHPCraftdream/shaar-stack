#![forbid(unsafe_code)]

#[path = "mod.rs"]
mod cli;

mod coordinator;
mod legacy;

use coordinator::coordinate;
use legacy::{Invocation, parse_invocation};

use std::{error::Error, fmt::Write as _, io::Write as _, path::PathBuf};

use shaar::{
    config::{
        ClientConfig, ClientEndpointOverrides, ClientOverrides, ConfigError, Fallback,
        ValidationKind, load_client_with_endpoint_overrides,
    },
    identity::{
        Identity,
        provision::{Role, default_data_dir, first_run_summary_lines, provision},
    },
    network::{Allowlist, Endpoint, Limits},
};
use tokio::net::TcpListener;

/// Identifies a failed stdout write so command wrappers can fail quietly.
#[derive(Debug)]
struct StdoutFailure;

impl std::fmt::Display for StdoutFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("stdout write failed")
    }
}

impl Error for StdoutFailure {}

/// Best-effort product diagnostics: a broken stderr must not panic or mask the
/// command's real result.
pub(crate) fn report_stderr(message: impl std::fmt::Display) {
    let stderr = std::io::stderr();
    let mut stderr = stderr.lock();
    let _ = writeln!(stderr, "{message}");
}

/// Write operator-facing stdout lines and report failures to the caller.
pub(crate) fn write_stdout_lines<'a>(
    lines: impl IntoIterator<Item = &'a str>,
) -> std::io::Result<()> {
    let stdout = std::io::stdout();
    let mut stdout = stdout.lock();
    for line in lines {
        stdout.write_all(line.as_bytes())?;
        stdout.write_all(b"\n")?;
    }
    stdout.flush()
}

// What the tests of the crate root reach through `use super::*`.
#[cfg(test)]
use coordinator::{
    abort_workers, admission_live, coordinate_until, coordinate_with_workers, worker_failure,
};
#[cfg(test)]
use shaar::network::{ForwardError, ForwardStats, NetworkError};
#[cfg(test)]
use tokio::{net::TcpStream, task::JoinSet};

async fn read_config(
    path: &std::path::Path,
    over: &ClientOverrides,
    endpoint_over: &ClientEndpointOverrides,
) -> Result<ClientConfig, Box<dyn Error>> {
    Ok(load_client_with_endpoint_overrides(path, over, endpoint_over).await?)
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut hex, "{byte:02x}").expect("hex formatting cannot fail");
    }
    hex
}

fn peer_from_config(config: &ClientConfig) -> Result<String, std::fmt::Error> {
    Ok(hex_bytes(config.server_key_bytes()))
}

/// Operator banner: the client's own key as `public_key`, the pinned server
/// key separately as `server`.
fn composed_banner(identity: &Identity, server_hex: &str, fallback: &str, hint: &str) -> String {
    let own = hex_bytes(&identity.public_key_bytes());
    format!(
        "composed startup: public_key={own} server={server_hex} fallback={fallback} server_address={hint}"
    )
}

trait RetryWrap: Sized {
    fn retrying_after_exhaustion(self) -> Self;

    /// Test-only observation at the attempt/role startup boundary.
    #[cfg(test)]
    fn retries_observed(&self) -> Option<bool> {
        None
    }
}

impl RetryWrap for shaar::startup::ClientRole {
    fn retrying_after_exhaustion(self) -> Self {
        shaar::startup::ClientRole::retrying_after_exhaustion(self)
    }

    #[cfg(test)]
    fn retries_observed(&self) -> Option<bool> {
        Some(self.retries_after_exhaustion())
    }
}

async fn retrying_start_until_shutdown<R, S>(
    role: R,
    exit_without_path: bool,
    shutdown: S,
    report: impl FnMut(String),
) -> (R, Option<Result<(), shaar::startup::StartupError>>)
where
    R: RetryWrap + shaar::startup::RepeatableStart,
    S: std::future::Future<Output = ()>,
{
    let mut role = if exit_without_path {
        role
    } else {
        role.retrying_after_exhaustion()
    };
    #[cfg(test)]
    if startup_boundary_test_hook(exit_without_path, &role) {
        return (
            role,
            Some(Err(shaar::startup::StartupError::BootstrapUnresolved)),
        );
    }
    let start = shaar::startup::start_repeating(&mut role, !exit_without_path, report);
    let started = start_until_shutdown(start, shutdown).await;
    (role, started)
}

#[cfg(test)]
tokio::task_local! {
    static STARTUP_BOUNDARY: std::cell::Cell<Option<(bool, Option<bool>)>>;
}

#[cfg(test)]
fn startup_boundary_test_hook<R: RetryWrap>(exit_without_path: bool, role: &R) -> bool {
    STARTUP_BOUNDARY
        .try_with(|slot| {
            if slot.get().is_some() {
                slot.set(Some((exit_without_path, role.retries_observed())));
                true
            } else {
                false
            }
        })
        .unwrap_or(false)
}

#[cfg(test)]
#[tokio::test]
async fn connect_dispatch_forwards_exit_policy_to_composed_role_start() {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let directory = std::env::temp_dir().join(format!(
        "shaar-client-dispatch-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let key = directory.join("client.key");
    let seed = std::array::from_fn(|index| if index < 16 { 0xDC } else { 0x47 });
    let text = shaar::identity::Identity::from_seed(seed)
        .export_text()
        .unwrap();
    shaar::identity::Identity::import_text(&key, &text)
        .await
        .unwrap();
    let config = directory.join("client.ktav");
    let key_path = key.to_string_lossy().replace('\\', "/");
    std::fs::write(
        &config,
        format!(
            "server: d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\n\
             listen: 127.0.0.1:0\n\
             key_file: {key_path}\n\
             fallback: standby\n\
             network: {{\n\
             \x20   mainline: {{\n\
             \x20       bind: 127.0.0.1:0\n\
             \x20       bootstrap: [\n\
             \x20           127.0.0.1:6881\n\
             \x20       ]\n\
             \x20   }}\n\
             \x20   signaling: {{\n\
             \x20       relay: 12D3KooWRhxsqdyvN1Cy4HDzPjKtdscPa9XUyqoqJwHSsGY8LQTQ\n\
             \x20       relay_address: 127.0.0.1:4001\n\
             \x20   }}\n\
             \x20   ygg: {{\n\
             \x20       peers: [\n\
             \x20           tcp://127.0.0.1:9001\n\
             \x20       ]\n\
             \x20   }}\n\
             }}\n"
        ),
    )
    .unwrap();
    for (flag, expected_retry) in [(false, true), (true, false)] {
        let mut args = vec!["shaar-client".to_owned(), "connect".to_owned()];
        if flag {
            args.push("--exit-without-path".to_owned());
        }
        args.extend(["--config".to_owned(), config.to_string_lossy().into_owned()]);
        // Distinct from either expected pair, so only a real hook write passes.
        STARTUP_BOUNDARY
            .scope(std::cell::Cell::new(Some((true, Some(true)))), async {
                let code = cli::main_as("shaar-client", args).await;
                assert_eq!(code, std::process::ExitCode::FAILURE);
                assert_eq!(
                    STARTUP_BOUNDARY.with(std::cell::Cell::get),
                    Some((flag, Some(expected_retry)))
                );
            })
            .await;
    }
    std::fs::remove_dir_all(directory).unwrap();
}

/// cancel-safe: NO — dropping the binary future can abandon joined cleanup.
async fn run_from_config(
    config_path: PathBuf,
    exit_without_path: bool,
    program: &'static str,
) -> Result<(), Box<dyn Error>> {
    let config = read_config(
        &config_path,
        &ClientOverrides::default(),
        &ClientEndpointOverrides::default(),
    )
    .await
    .map_err(|error| format!("configuration: {error}"))?;
    let identity =
        shaar::identity::load_unlocked_default(config.key_file().to_path_buf(), "Key password: ")
            .await?;
    run_configured(config, identity, None, exit_without_path, program).await
}

/// Shared startup tail: composed or legacy direct-only. `announce` lines are
/// printed right after each readiness line; `None` keeps today's output.
async fn run_configured(
    config: ClientConfig,
    identity: Identity,
    announce: Option<&[String]>,
    exit_without_path: bool,
    program: &'static str,
) -> Result<(), Box<dyn Error>> {
    let key_hex = peer_from_config(&config)?;
    // Composed startup: the shared role layer owns dialing and fallback; the
    // configured fallback is genuinely honored here, and server_address is
    // only an optional explicit direct-address hint.
    if config.network().is_some() {
        let fallback = match config.fallback() {
            Fallback::Standby => "standby",
            Fallback::Signal => "signal",
        };
        let hint = match config.server_address() {
            Some(address) => address.to_string(),
            None => "none".to_owned(),
        };
        report_stderr(format_args!(
            "{program}: {}",
            composed_banner(&identity, &key_hex, fallback, &hint)
        ));
        let limits = Limits::new(1).map_err(|_| "client session limit out of range")?;
        // Truthful signal errors: a failed console handler is reported, not
        // swallowed, after the role future returns.
        let signal_failure = std::sync::Arc::new(std::sync::Mutex::new(None::<std::io::Error>));
        let slot = std::sync::Arc::clone(&signal_failure);
        let role = shaar::startup::ClientRole::new(
            config.clone(),
            &identity,
            limits,
            shaar::startup::RoleOptions::products(),
        )
        .map_err(|error| -> Box<dyn Error> { format!("composed startup: {error}").into() })?;
        let mut shutdown = std::pin::pin!(async {
            if let Err(error) = shutdown_signal().await {
                *slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(error);
            }
        });
        // Primary/secondary truthful contract: the start or run outcome is
        // primary, the joined close secondary. A start failure retains
        // pending rollback in `Starting`, so the production error caller
        // still drives `role.shutdown()` instead of dropping the role into
        // the runtime-exit drop path.
        let (mut role, started) =
            retrying_start_until_shutdown(role, exit_without_path, &mut shutdown, |line| {
                report_stderr(line)
            })
            .await;
        let mut stdout_failed = false;
        let mut primary: Option<shaar::startup::StartupError> = match started {
            Some(Ok(())) => {
                // Announce the bound listener while the run loop serves.
                let mut listening = std::pin::pin!(role.listening());
                let mut announced = false;
                let mut run = std::pin::pin!(role.run(&mut shutdown));
                loop {
                    tokio::select! {
                        result = &mut run => break result.err(),
                        address = &mut listening, if !announced => {
                            announced = true;
                            if let Some(address) = address {
                                let listening = format!("listening={address}");
                                if write_stdout_lines(
                                    std::iter::once(listening.as_str()).chain(
                                        announce.into_iter().flatten().map(String::as_str),
                                    ),
                                )
                                .is_err()
                                {
                                    stdout_failed = true;
                                    break None;
                                }
                            }
                        }
                    }
                }
            }
            Some(Err(error)) => Some(error),
            None => None,
        };
        let secondary = role.shutdown().await.err();
        let role_result: Result<(), String> = match (primary.take(), secondary) {
            (Some(error), Some(close)) => Err(format!("{error}; joined close failed: {close}")),
            (Some(error), None) | (None, Some(error)) => Err(error.to_string()),
            (None, None) => Ok(()),
        };
        let signal_error = signal_failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        match (role_result, signal_error, stdout_failed) {
            (Err(role_error), Some(signal_error), _) => {
                return Err(format!(
                    "composed startup: {role_error}; console signal handler failed: {signal_error}"
                )
                .into());
            }
            (Err(role_error), None, _) => {
                return Err(format!("composed startup: {role_error}").into());
            }
            (Ok(()), Some(signal_error), _) => {
                return Err(format!("console signal handler failed: {signal_error}").into());
            }
            (Ok(()), None, true) => return Err(StdoutFailure.into()),
            (Ok(()), None, false) => return Ok(()),
        }
    }
    // Legacy direct-only path: no network settings configured.
    let address = config
        .server_address()
        .ok_or("server_address is required for direct-only operation without network settings")?;
    match config.fallback() {
        Fallback::Standby => report_stderr(format_args!(
            "{program}: no composed network settings; running direct-only; configured fallback standby is not active"
        )),
        Fallback::Signal => report_stderr(format_args!(
            "{program}: no composed network settings; running direct-only; configured fallback signal is not active"
        )),
    }
    let listener = TcpListener::bind(config.listen().ok_or("missing listen address")?)
        .await
        .map_err(|error| {
            let kind = error.kind();
            std::io::Error::new(kind, format!("listen bind failed ({kind:?})"))
        })?;
    let bind = if address.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };
    let endpoint = Endpoint::bind_with_settings(
        &identity,
        bind,
        Allowlist::default(),
        Limits::new(1)?,
        config.connection(),
    )
    .await?;
    let listening = format!("listening={}", listener.local_addr()?);
    if write_stdout_lines(
        std::iter::once(listening.as_str())
            .chain(announce.into_iter().flatten().map(String::as_str)),
    )
    .is_err()
    {
        drop(listener);
        endpoint.close().await;
        return Err(StdoutFailure.into());
    }
    let settings = config.connection();
    coordinate(listener, endpoint, key_hex, address, settings, program).await
}

/// Preserves today's `./client.ktav` behavior; a stat error is reported,
/// not silently treated as absent.
async fn legacy_config_present(path: &std::path::Path) -> Result<bool, std::io::Error> {
    tokio::fs::try_exists(path).await
}

async fn run_auto(program: &'static str) -> Result<(), Box<dyn Error>> {
    match legacy_config_present(std::path::Path::new("client.ktav")).await {
        Ok(true) => run_from_config(PathBuf::from("client.ktav"), false, program).await,
        Ok(false) => run_first_run(None, None, program).await,
        Err(error) => Err(unreadable_config(&error).into()),
    }
}

/// A configuration whose presence cannot be told, in the words of the loader.
fn unreadable_config(error: &std::io::Error) -> String {
    let kind = error.kind();
    format!("configuration: configuration file loading failed ({kind:?})")
}

/// First-run decision: ready to start, or a guided next step the operator
/// must take (a client cannot guess the server key or address).
enum FirstRunState {
    Ready {
        config: Box<ClientConfig>,
        identity: Box<Identity>,
        block: Vec<String>,
    },
    MissingKey {
        block: Vec<String>,
        error: String,
    },
    MissingAddress {
        block: Vec<String>,
        error: String,
    },
}

async fn first_run_state(
    base: &std::path::Path,
    server: Option<String>,
    server_address: Option<String>,
    program: &'static str,
) -> Result<FirstRunState, String> {
    let provisioned = provision(
        Role::Client,
        base,
        server.as_deref(),
        server_address.as_deref(),
    )
    .await
    .map_err(|error| format!("first run: {error}"))?;
    let summary = first_run_summary_lines(Role::Client, &provisioned.report, &provisioned.identity);
    let config = read_config(
        &provisioned.report.paths.config,
        &ClientOverrides {
            server: server.clone(),
            ..Default::default()
        },
        &ClientEndpointOverrides {
            server_address: server_address.clone(),
        },
    )
    .await;
    let config = match config {
        Ok(config) => config,
        Err(error) => {
            if let Some(ConfigError::Validation {
                field: "server",
                kind: ValidationKind::MissingRequired,
            }) = error.downcast_ref::<ConfigError>()
            {
                let mut block = summary;
                block.push("no server key configured".to_owned());
                block.push(format!(
                    "next step: run {program} <server-public-key> <server-address>"
                ));
                return Ok(FirstRunState::MissingKey {
                    block,
                    error: error.to_string(),
                });
            }
            return Err(format!("configuration: {error}"));
        }
    };
    if config.network().is_none() && config.server_address().is_none() {
        let mut block = summary;
        block.push("no server address configured".to_owned());
        block.push(format!(
            "next step: run {program} {} <server-address>",
            hex_bytes(config.server_key_bytes())
        ));
        return Ok(FirstRunState::MissingAddress {
            block,
            error: "server_address is required for direct-only operation without network settings"
                .to_owned(),
        });
    }
    let mut block = summary;
    block.push(format!(
        "your public key for the server allowlist: public_key={}",
        hex_bytes(&provisioned.identity.public_key_bytes())
    ));
    block.push(format!(
        "pinned server: public_key={} address={}",
        hex_bytes(config.server_key_bytes()),
        config
            .server_address()
            .map(|address| address.to_string())
            .unwrap_or_else(|| "none".to_owned())
    ));
    block.push(
        "add your key as one line to the server allowlist file, then restart the server".to_owned(),
    );
    Ok(FirstRunState::Ready {
        config: Box::new(config),
        identity: Box::new(provisioned.identity),
        block,
    })
}

async fn run_first_run(
    server: Option<String>,
    server_address: Option<String>,
    program: &'static str,
) -> Result<(), Box<dyn Error>> {
    let base = default_data_dir().map_err(|error| format!("first run: {error}"))?;
    match first_run_state(&base, server, server_address, program).await {
        Err(error) => Err(error.into()),
        Ok(FirstRunState::MissingKey { block, error })
        | Ok(FirstRunState::MissingAddress { block, error }) => {
            if write_stdout_lines(block.iter().map(String::as_str)).is_err() {
                return Err(StdoutFailure.into());
            }
            Err(error.into())
        }
        Ok(FirstRunState::Ready {
            config,
            identity,
            block,
        }) => run_configured(*config, *identity, Some(block.as_slice()), false, program).await,
    }
}

/// cancel-safe: NO — dropping a listener can discard a notification.
async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let mut ctrl_break = tokio::signal::windows::ctrl_break()?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            event = ctrl_break.recv() => event.ok_or_else(|| std::io::Error::other("ctrl-break listener closed")),
        }
    }
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        // Service managers stop daemons with SIGTERM.
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            event = terminate.recv() => event.ok_or_else(|| std::io::Error::other("SIGTERM listener closed")),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        tokio::signal::ctrl_c().await
    }
}

/// cancel-safe: NO — a losing startup waiter is dropped; its owner must join cleanup.
async fn start_until_shutdown<T>(
    startup: impl std::future::Future<Output = T>,
    shutdown: impl std::future::Future<Output = ()>,
) -> Option<T> {
    tokio::select! {
        biased;
        () = shutdown => None,
        result = startup => Some(result),
    }
}

/// Library entry of the Client role: the legacy process arguments, including
/// `argv[0]`, in one invocation per process (the command handlers may exit and
/// the password sources install once).
pub async fn run(args: Vec<String>) -> std::process::ExitCode {
    run_as("shaar-client", args).await
}

/// The same entry under the display name `program`: it names the subcommand
/// help and usage (the unified `shaar` binary passes `shaar client`) and
/// prefixes the errors of the legacy forms; the legacy outputs are unchanged.
pub async fn run_as(program: &'static str, args: Vec<String>) -> std::process::ExitCode {
    if cli::is_cli_invocation(&args) {
        return cli::main_as(program, args).await;
    }
    let result = match parse_invocation(program, args) {
        Ok(Invocation::Config(path)) => run_from_config(path, false, program).await,
        Ok(Invocation::Auto) => run_auto(program).await,
        Ok(Invocation::FirstRun {
            server,
            server_address,
        }) => run_first_run(server, server_address, program).await,
        Err(error) => Err(error.into()),
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            if error.downcast_ref::<StdoutFailure>().is_none() {
                report_stderr(format_args!("{program}: {error}"));
            }
            std::process::ExitCode::FAILURE
        }
    }
}

/// The Client subcommand tree under the given display program name, for help,
/// usage and parse checks by the unified binary.
pub fn client_role_command(program: &'static str) -> clap::Command {
    cli::command_named(program)
}

/// Whether the arguments (display name included) name a Client subcommand.
pub fn is_client_role_invocation(program_args: &[String]) -> bool {
    cli::is_cli_invocation(program_args)
}

/// The `connect` subcommand: the legacy `--config` start on the file of the chosen place.
async fn connect_command(
    place: cli::Place,
    exit_without_path: bool,
    program: &'static str,
) -> std::process::ExitCode {
    match connect(&place, exit_without_path, program).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            if error.downcast_ref::<StdoutFailure>().is_none() {
                report_stderr(format_args!("{program}: {error}"));
            }
            std::process::ExitCode::FAILURE
        }
    }
}

async fn connect(
    place: &cli::Place,
    exit_without_path: bool,
    program: &'static str,
) -> Result<(), Box<dyn Error>> {
    let path = cli::config_path(place)?;
    match tokio::fs::try_exists(&path).await {
        Ok(true) => run_from_config(path, exit_without_path, program).await,
        Ok(false) => Err(missing_config_message(program, &path).into()),
        Err(error) => Err(unreadable_config(&error).into()),
    }
}

/// The failure of `connect` before any `init`, naming the command of the running program.
fn missing_config_message(program: &str, path: &std::path::Path) -> String {
    format!(
        "no configuration at {}: run `{program} init <server-key>` first",
        path.display()
    )
}

#[cfg(test)]
#[path = "../startup_tests.rs"]
mod startup_tests;

#[cfg(test)]
#[path = "../task156_tests.rs"]
mod task156_tests;

#[cfg(test)]
#[path = "../behavior_tests.rs"]
mod behavior_tests;

#[cfg(test)]
#[path = "../operator_tests.rs"]
mod operator_tests;

#[cfg(test)]
#[path = "../first_run_tests.rs"]
mod first_run_tests;

#[cfg(test)]
#[path = "tests/legacy.rs"]
mod tests;
