//! The start when no bootstrap name resolved: the stored warm DHT nodes, under
//! the warm cache's own freshness, size and address rules. The strict
//! `verified` mode keeps its typed failure.

use std::path::PathBuf;

use crate::config::{BootstrapStartNote, NetworkSettings};
use crate::native_discovery::runtime::publisher::warm_cache::program::warm_candidates;

use super::StartupError;

/// The owned DHT takes at most this many numeric bootstrap nodes.
const MAX_BOOTSTRAP_NODES: usize = 4;

/// The two failures of a mode that may fall back; `verified` has its own.
fn no_name_resolved(error: &StartupError) -> bool {
    matches!(
        error,
        StartupError::BootstrapUnresolved | StartupError::BootstrapDnsLastResort { .. }
    )
}

/// Replaces an "every name failed" outcome by a start from the warm nodes of
/// `dir`; every other outcome, and an empty cache, pass through unchanged.
/// cancel-safe: YES — the cache read changes no state the caller can see.
pub(super) async fn warm_start(
    network: Option<&NetworkSettings>,
    resolved: Result<Option<NetworkSettings>, StartupError>,
    dir: Option<PathBuf>,
) -> Result<Option<NetworkSettings>, StartupError> {
    let error = match resolved {
        Err(error) if no_name_resolved(&error) => error,
        other => return other,
    };
    let (Some(network), Some(dir)) = (network, dir) else {
        return Err(error);
    };
    let Some(mainline) = network.mainline() else {
        return Err(error);
    };
    let mut nodes = warm_candidates(&dir).await;
    nodes.truncate(MAX_BOOTSTRAP_NODES);
    if nodes.is_empty() {
        return Err(error);
    }
    let note = BootstrapStartNote::WarmNodes(nodes.len());
    Ok(Some(
        network
            .with_mainline(mainline.with_resolved(&nodes))
            .with_start_notes(vec![note]),
    ))
}
