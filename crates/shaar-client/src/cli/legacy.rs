use std::path::PathBuf;

/// Startup selection: explicit config file, zero-config auto mode, or the
/// guided first run with positional server key/address.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Invocation {
    Config(PathBuf),
    Auto,
    FirstRun {
        server: Option<String>,
        server_address: Option<String>,
    },
}

pub(super) fn parse_invocation(
    program: &str,
    args: impl IntoIterator<Item = String>,
) -> Result<Invocation, String> {
    let mut args = args.into_iter();
    let _ = args.next();
    let positionals: Vec<String> = args.collect();
    match positionals.as_slice() {
        [] => Ok(Invocation::Auto),
        [flag, path] if flag == "--config" && !path.is_empty() => {
            Ok(Invocation::Config(path.into()))
        }
        [server] if !server.starts_with('-') => Ok(Invocation::FirstRun {
            server: Some(server.clone()),
            server_address: None,
        }),
        [server, address] if !server.starts_with('-') && !address.starts_with('-') => {
            Ok(Invocation::FirstRun {
                server: Some(server.clone()),
                server_address: Some(address.clone()),
            })
        }
        _ => Err(format!(
            "usage: {program} [--config PATH] | [server-key [server-address]]"
        )),
    }
}
