#![forbid(unsafe_code)]

use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
    process::ExitCode,
};

use shaar::identity::PeerKey;
use shaar::{
    AllowList,
    config::{ConfigError, Fallback, ServerOverrides, ValidationKind, load_server},
    identity::{
        Identity,
        provision::{Role, first_run_summary_lines, provision},
    },
    network::{
        Allowlist, Endpoint, ForwardError, Limits, MAX_SESSIONS_PER_KEY, RefusalLines, ServeReport,
        observe,
    },
};
use tokio::{
    sync::watch,
    task::{AbortHandle, JoinSet},
};

#[path = "mod.rs"]
mod cli;

#[cfg(test)]
#[path = "../first_run_tests.rs"]
mod first_run_tests;

#[cfg(test)]
#[path = "../startup_tests.rs"]
mod startup_tests;

#[cfg(test)]
#[path = "../tests.rs"]
mod tests;

const MAX_SESSIONS: usize = 32;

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

/// The allowlist through the SDK's one parser, with its operator text.
async fn load_allowlist(path: &Path) -> Result<AllowList, String> {
    AllowList::read(path)
        .await
        .map_err(|error| error.to_string())
}

#[derive(Debug)]
enum Invocation {
    Config(PathBuf),
    FirstRun { target: Option<String> },
}

fn parse_invocation(
    program: &str,
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Result<Invocation, String> {
    let usage = format!("usage: {program} [--config <path.ktav> | <target>]");
    let mut args = args.into_iter();
    let _program = args.next();
    match (args.next(), args.next()) {
        (Some(flag), Some(path)) if flag == "--config" && args.next().is_none() => {
            Ok(Invocation::Config(path.into()))
        }
        (None, None) => Ok(Invocation::FirstRun { target: None }),
        (Some(arg), None) if !arg.to_string_lossy().starts_with('-') => {
            let text = arg.to_str().ok_or_else(|| usage.clone())?;
            Ok(Invocation::FirstRun {
                target: Some(text.to_owned()),
            })
        }
        _ => Err(usage.clone()),
    }
}

/// Library entry of the Server role: the legacy process arguments, including
/// `argv[0]`, in one invocation per process (the command handlers may exit and
/// the password sources install once).
pub async fn run(args: Vec<std::ffi::OsString>) -> ExitCode {
    run_as("shaar-server", args).await
}

/// The same entry under the display name `program`: it names the subcommand
/// help and usage (the unified `shaar` binary passes `shaar server`) and
/// prefixes the errors of the legacy forms; the legacy outputs are unchanged.
pub async fn run_as(program: &'static str, args: Vec<std::ffi::OsString>) -> ExitCode {
    if cli::is_cli_invocation(&args) {
        return cli::main_as(program, args).await;
    }
    let invocation = match parse_invocation(program, args) {
        Ok(invocation) => invocation,
        Err(error) => {
            eprintln!("{program}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let result = match invocation {
        Invocation::Config(path) => run_from_config(path, None, program).await,
        Invocation::FirstRun { target } => run_first_run(target, program).await,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{program}: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The Server subcommand tree under the display name `program`, for help,
/// usage and parse checks by the unified binary.
pub fn server_role_command(program: &'static str) -> clap::Command {
    cli::command_named(program)
}

/// Whether the arguments (display name included) name a Server subcommand.
pub fn is_server_role_invocation(args: &[std::ffi::OsString]) -> bool {
    cli::is_cli_invocation(args)
}

async fn run_from_config(
    config_path: PathBuf,
    target: Option<String>,
    program: &'static str,
) -> Result<(), String> {
    let overrides = ServerOverrides {
        target,
        ..ServerOverrides::default()
    };
    let config = load_server(config_path, &overrides)
        .await
        .map_err(|error| format!("configuration: {error}"))?;
    let key = config.identity_key_file().ok_or("missing key_file")?;
    let identity = shaar::identity::load_unlocked_default(key, "Key password: ")
        .await
        .map_err(|error| shaar::identity::key_load_message(&error))?;
    let path = config.allowlist_file().ok_or("missing allowlist_path")?;
    let keys = load_allowlist(path).await?;
    run_configured(config, identity, keys, None, program).await
}

enum FirstRunState {
    Ready {
        config: Box<shaar::config::ServerConfig>,
        identity: Box<Identity>,
        keys: AllowList,
        block: Vec<String>,
    },
    MissingTarget {
        block: Vec<String>,
        error: String,
    },
}

async fn first_run_state(
    base: &Path,
    target: Option<String>,
    program: &'static str,
) -> Result<FirstRunState, String> {
    let provisioned = provision(Role::Server, base, None, None)
        .await
        .map_err(|error| format!("first run: {error}"))?;
    let report = &provisioned.report;
    let identity = provisioned.identity;
    let overrides = ServerOverrides {
        target: target.clone(),
        ..ServerOverrides::default()
    };
    let config = match load_server(&report.paths.config, &overrides).await {
        Err(ConfigError::Validation {
            field: "target",
            kind: ValidationKind::MissingRequired,
        }) => {
            let mut block = first_run_summary_lines(Role::Server, report, &identity);
            block.push("no forward target configured".to_owned());
            block.push(format!(
                "next step: run {program} <target:port> or set target: in {}",
                report.paths.config.display()
            ));
            return Ok(FirstRunState::MissingTarget {
                block,
                error: ConfigError::Validation {
                    field: "target",
                    kind: ValidationKind::MissingRequired,
                }
                .to_string(),
            });
        }
        Err(other) => return Err(format!("configuration: {other}")),
        Ok(config) => config,
    };
    let path = config.allowlist_file().ok_or("missing allowlist_path")?;
    let keys = load_allowlist(path).await?;
    let mut block = first_run_summary_lines(Role::Server, report, &identity);
    block.push(
        "clients connect direct: give each client this public key and this machine's address with the bound port"
            .to_owned(),
    );
    block.push(if keys.is_empty() {
        format!(
            "allowlist {}: empty - append each client's public key as one line, then restart the server to admit it",
            path.display()
        )
    } else {
        format!(
            "allowlist {}: {} client key(s) loaded; edits apply after a restart",
            path.display(),
            keys.len()
        )
    });
    let target = config.forward_target().ok_or("missing target")?;
    block.push(format!("forward target: {target}"));
    Ok(FirstRunState::Ready {
        config: Box::new(config),
        identity: Box::new(identity),
        keys,
        block,
    })
}

async fn run_first_run(target: Option<String>, program: &'static str) -> Result<(), String> {
    let base =
        shaar::identity::default_data_dir().map_err(|error| format!("first run: {error}"))?;
    run_first_run_in(base, target, program).await
}

/// The `run` subcommand: the same three starts as the legacy forms, in the chosen place.
async fn run_command(place: cli::Place, target: Option<String>, program: &'static str) -> ExitCode {
    let result = match (place.config, place.dir) {
        (Some(path), _) => run_from_config(path, target, program).await,
        (None, Some(dir)) => run_first_run_in(dir, target, program).await,
        (None, None) => run_first_run(target, program).await,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{program}: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run_first_run_in(
    base: PathBuf,
    target: Option<String>,
    program: &'static str,
) -> Result<(), String> {
    match first_run_state(&base, target, program).await? {
        FirstRunState::MissingTarget { block, error } => {
            for line in &block {
                println!("{line}");
            }
            Err(error)
        }
        FirstRunState::Ready {
            config,
            identity,
            keys,
            block,
        } => run_configured(*config, *identity, keys, Some(block), program).await,
    }
}

/// The thread total of the serving runtime, for both shapes. A composed total
/// below four stays on the caller's runtime: the role refuses it with its own line.
fn serving_total(config: &shaar::config::ServerConfig) -> Option<u32> {
    let direct = config.network().is_none();
    let total = config.program_threads().map(std::num::NonZeroU32::get);
    total.filter(|total| direct || *total >= 4)
}

async fn run_configured(
    config: shaar::config::ServerConfig,
    identity: Identity,
    keys: AllowList,
    announce: Option<Vec<String>>,
    program: &'static str,
) -> Result<(), String> {
    let total = serving_total(&config);
    let serve = move || async move {
        run_configured_inner(config, identity, keys, announce.as_deref(), program).await
    };
    shaar::startup::run_with_thread_total(total, serve).await
}

async fn run_configured_inner(
    config: shaar::config::ServerConfig,
    identity: Identity,
    keys: AllowList,
    announce: Option<&[String]>,
    program: &'static str,
) -> Result<(), String> {
    let allowlist =
        Allowlist::new(keys.keys()).map_err(|_| "allowlist exceeds 256 entries".to_owned())?;
    // Composed startup: the shared role layer owns listeners, fallback and
    // relay negotiation; the configured fallback is genuinely honored here.
    // The role constructor attaches the program budget itself (same shared
    // helper as `attach_server_budget`), so nothing is attached here — the
    // identity registers exactly once.
    if config.network().is_some() {
        let fallback = match config.fallback() {
            Fallback::Standby => "standby",
            Fallback::Signal => "signal",
        };
        let mut key_hex = String::with_capacity(64);
        for byte in identity.public_key_bytes() {
            write!(&mut key_hex, "{byte:02x}").expect("hex formatting cannot fail");
        }
        eprintln!("{program}: composed startup: public_key={key_hex} fallback={fallback}");
        let limits =
            Limits::new(MAX_SESSIONS).map_err(|_| "session limit out of range".to_owned())?;
        // Truthful signal errors: a failed console handler is reported, not
        // swallowed, after the role future returns.
        let signal_failure = std::sync::Arc::new(std::sync::Mutex::new(None::<std::io::Error>));
        let slot = std::sync::Arc::clone(&signal_failure);
        let mut role = shaar::startup::ServerRole::new(
            config.clone(),
            &identity,
            allowlist,
            limits,
            shaar::startup::RoleOptions::products(),
        )
        .map_err(|error| format!("composed startup: {error}"))?;
        // The constructor attached the registration above and holds it; the
        // role activates the account at admission and releases it with the
        // joined close.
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
        // Without internet the start is repeated until the bootstrap names resolve.
        let start = shaar::startup::start_repeating(&mut role, true, |line| eprintln!("{line}"));
        let started = start_until_shutdown(start, &mut shutdown).await;
        let mut primary: Option<shaar::startup::StartupError> = match started {
            Some(Ok(())) => {
                if let Some(address) = role.native_addr() {
                    println!("bound={address} public_key={key_hex}");
                    if let Some(announce) = announce {
                        for line in announce {
                            println!("{line}");
                        }
                    }
                }
                role.run(&mut shutdown).await.err()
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
        match (role_result, signal_error) {
            (Err(role_error), Some(signal_error)) => {
                return Err(format!(
                    "composed startup: {role_error}; console signal handler failed: {signal_error}"
                ));
            }
            (Err(role_error), None) => return Err(format!("composed startup: {role_error}")),
            (Ok(()), Some(signal_error)) => {
                return Err(format!("console signal handler failed: {signal_error}"));
            }
            (Ok(()), None) => return Ok(()),
        }
    }
    // Legacy direct-only path: no network settings configured.
    let notice = shaar::startup::direct_only_notice(config.fallback());
    eprintln!("{program}: warning: {notice}");
    let target = config.forward_target().ok_or("missing target")?;
    let bind = config.bind();
    if bind.ip().is_unspecified() {
        eprintln!("{program}: warning: signal negotiation is unsupported; direct connections only");
        eprintln!(
            "{program}: listening on wildcard bind {bind}; this is not a dialable destination"
        );
        eprintln!("{program}: provide clients a reachable host address and port for this listener");
    } else {
        eprintln!("{program}: warning: signal negotiation is unsupported; direct connections only");
    }
    // Attach the program budget registration once for the direct path; the
    // composed path attaches through `ServerRole::new` itself, so this runs
    // on only one of the two startup shapes.
    let budget = shaar::startup::attach_server_budget(&config, &identity)
        .map_err(|error| format!("program budget attachment failed: {error}"))?;
    let mut endpoint = Endpoint::bind(
        &identity,
        bind,
        allowlist,
        Limits::new(MAX_SESSIONS).unwrap(),
    )
    .await
    .map_err(|error| format!("endpoint bind failed: {error}"))?;
    println!(
        "bound={} public_key={}",
        endpoint.local_addr(),
        endpoint.id()
    );
    if let Some(announce) = announce {
        for line in announce {
            println!("{line}");
        }
    }

    // Activate the budget registration once for the whole endpoint loop;
    // every accepted session serves through the same stream gate.
    let activation = budget
        .as_ref()
        .map(|budget| {
            budget
                .activate()
                .map_err(|error| format!("program budget activation failed: {error}"))
        })
        .transpose()?;
    let mut shutdown = Box::pin(shutdown_signal());
    let mut sessions = JoinSet::new();
    let outcome = server_loop_with_options(
        &mut endpoint,
        target,
        &mut shutdown,
        GateLoopOptions {
            session_limit: MAX_SESSIONS,
            serving_budget: budget,
            program,
        },
        &mut sessions,
        || std::future::ready(()),
        &mut RefusalLines::default(),
    )
    .await;
    drop(activation);
    endpoint.close().await;
    outcome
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

trait SessionSource: Send {
    /// cancel-safe: YES — the accept loop drops this call whenever another arm wins and
    /// calls it again, so a dropped call must lose no attempt.
    fn next_session(
        &mut self,
    ) -> impl std::future::Future<
        Output = Result<shaar::network::Session, shaar::network::NetworkError>,
    > + Send;
}

impl SessionSource for Endpoint {
    fn next_session(
        &mut self,
    ) -> impl std::future::Future<
        Output = Result<shaar::network::Session, shaar::network::NetworkError>,
    > + Send {
        self.accept()
    }
}

/// Gated-loop options: the admission bound, the optional program-budget
/// serving seam (each accepted session then serves under the budget's gate
/// via `ServerBudget::serve_target`) and the program name for error text.
struct GateLoopOptions {
    session_limit: usize,
    serving_budget: Option<shaar::startup::facade::ServerBudget>,
    program: &'static str,
}

/// cancel-safe: NO — the caller must abort and join retained session tasks.
#[cfg(test)]
async fn server_loop_with_gate<F, G>(
    endpoint: &mut impl SessionSource,
    target: std::net::SocketAddr,
    session_limit: usize,
    shutdown: &mut std::pin::Pin<Box<impl std::future::Future<Output = std::io::Result<()>>>>,
    sessions: &mut JoinSet<Result<ServeReport, ForwardError>>,
    after_serve: F,
    program: &'static str,
) -> Result<(), String>
where
    F: Fn() -> G + Clone + Send + 'static,
    G: std::future::Future<Output = ()> + Send + 'static,
{
    server_loop_with_options(
        endpoint,
        target,
        shutdown,
        GateLoopOptions {
            session_limit,
            serving_budget: None,
            program,
        },
        sessions,
        after_serve,
        &mut RefusalLines::default(),
    )
    .await
}

/// cancel-safe: NO — the caller must abort and join retained session tasks.
async fn server_loop_with_options<F, G>(
    endpoint: &mut impl SessionSource,
    target: std::net::SocketAddr,
    shutdown: &mut std::pin::Pin<Box<impl std::future::Future<Output = std::io::Result<()>>>>,
    options: GateLoopOptions,
    sessions: &mut JoinSet<Result<ServeReport, ForwardError>>,
    after_serve: F,
    refusals: &mut RefusalLines,
) -> Result<(), String>
where
    F: Fn() -> G + Clone + Send + 'static,
    G: std::future::Future<Output = ()> + Send + 'static,
{
    let program = options.program;
    let session_limit = options.session_limit;
    let (stop_sender, stop_receiver) = watch::channel(false);
    // The per-key session cap: one entry per session task, free as soon as the task ends.
    let mut places: Vec<(PeerKey, AbortHandle)> = Vec::new();
    let outcome = 'run: loop {
        while let Some(result) = sessions.try_join_next() {
            match result {
                Ok(Ok(report)) => {
                    observe::emit(observe::session_line(
                        observe::Product::Server,
                        observe::RoutePath::Native,
                        observe::SessionOutcome::of_report(&report),
                    ));
                }
                Ok(Err(error)) => {
                    observe::emit(observe::session_line(
                        observe::Product::Server,
                        observe::RoutePath::Native,
                        observe::SessionOutcome::of_error(&error),
                    ));
                    if matches!(error, ForwardError::TaskFailure) {
                        break 'run Err("session forwarding task failed".into());
                    }
                }
                Err(error) => break 'run Err(format!("session task failed: {error}")),
            }
        }
        let due = refusals.deadline();
        tokio::select! {
            biased;
            signal = shutdown.as_mut() => match signal {
                Ok(()) => break 'run Ok(()),
                Err(error) => break 'run Err(format!("console signal handler failed: {error}")),
            },
            () = RefusalLines::wait(due) => refusals.flush(),
            result = sessions.join_next(), if sessions.len() >= session_limit => {
                match result {
                    Some(Ok(Ok(report))) => {
                        observe::emit(observe::session_line(
                            observe::Product::Server,
                            observe::RoutePath::Native,
                            observe::SessionOutcome::of_report(&report),
                        ));
                    }
                    Some(Ok(Err(error))) => {
                        observe::emit(observe::session_line(
                            observe::Product::Server,
                            observe::RoutePath::Native,
                            observe::SessionOutcome::of_error(&error),
                        ));
                        if matches!(error, ForwardError::TaskFailure) {
                            break 'run Err("session forwarding task failed".into());
                        }
                    }
                    Some(Err(error)) => break 'run Err(format!("session task failed: {error}")),
                    None => {},
                }
            }
            accepted = endpoint.next_session(), if sessions.len() < session_limit => {
                match accepted {
                    Ok(mut session) => {
                        let peer = session.peer_id();
                        places.retain(|(_, task)| !task.is_finished());
                        let held = places.iter().filter(|(key, _)| *key == peer).count();
                        if held >= MAX_SESSIONS_PER_KEY {
                            refusals.refused(&format!(
                                "{program}: rejected/failed session: \
                                 over the live-session limit of its key"
                            ));
                            continue 'run;
                        }
                        observe::emit(observe::server_route(observe::RoutePath::Native));
                        let mut stop = stop_receiver.clone();
                        let after_serve = after_serve.clone();
                        let budget = options.serving_budget.clone();
                        let task = sessions.spawn(async move {
                            let stop = async move {
                                if *stop.borrow() { return; }
                                let _ = stop.changed().await;
                            };
                            let result = match budget {
                                Some(budget) => {
                                    budget.serve_target(&mut session, target, stop).await
                                }
                                None => session.serve(target, stop).await,
                            };
                            after_serve().await;
                            result
                        });
                        places.push((peer, task));
                    }
                    Err(shaar::network::NetworkError::Closed) => break 'run Err("SDK endpoint closed unexpectedly".into()),
                    Err(error) => {
                        refusals.refused(&format!("{program}: rejected/failed session: {error}"));
                    }
                }
            }
        }
    };
    let _ = stop_sender.send(true);
    let drain_error = drain_sessions(sessions).await;
    match (outcome, drain_error) {
        (Err(error), _) => Err(error),
        (Ok(()), Some(error)) => Err(error),
        (outcome, None) => outcome,
    }
}

async fn drain_sessions(
    sessions: &mut JoinSet<Result<ServeReport, ForwardError>>,
) -> Option<String> {
    let mut drain_error = None;
    while let Some(result) = sessions.join_next().await {
        match result {
            Err(error) => {
                drain_error.get_or_insert_with(|| format!("session task failed: {error}"));
            }
            Ok(Err(ForwardError::TaskFailure)) => {
                drain_error.get_or_insert_with(|| "session forwarding task failed".to_owned());
            }
            Ok(Ok(report)) => {
                observe::emit(observe::session_line(
                    observe::Product::Server,
                    observe::RoutePath::Native,
                    observe::SessionOutcome::of_report(&report),
                ));
            }
            Ok(Err(error)) => {
                observe::emit(observe::session_line(
                    observe::Product::Server,
                    observe::RoutePath::Native,
                    observe::SessionOutcome::of_error(&error),
                ));
            }
        }
    }
    drain_error
}
