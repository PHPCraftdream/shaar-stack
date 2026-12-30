//! The first run of the server: what it provisions, what it prints and when it serves.

use std::path::{Path, PathBuf};

use shaar::{
    AllowList,
    config::{ConfigError, ServerOverrides, ValidationKind, load_server},
    identity::{
        Identity,
        provision::{Role, first_run_summary_lines, provision},
    },
};

use super::{load_allowlist, run_configured};

pub(super) enum FirstRunState {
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

pub(super) async fn first_run_state(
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

pub(super) async fn run_first_run(
    target: Option<String>,
    program: &'static str,
) -> Result<(), String> {
    let base =
        shaar::identity::default_data_dir().map_err(|error| format!("first run: {error}"))?;
    run_first_run_in(base, target, program).await
}

pub(super) async fn run_first_run_in(
    base: PathBuf,
    target: Option<String>,
    program: &'static str,
) -> Result<(), String> {
    match first_run_state(&base, target, program).await? {
        FirstRunState::MissingTarget { block, error } => {
            for line in &block {
                if super::cli::write_stdout_line(line).is_err() {
                    return Err(super::STDOUT_WRITE_FAILED.to_owned());
                }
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
