//! The hand-over of the resolved bootstrap nodes to the owner task.
//!
//! The resolution is not `Send`, so the role drives it while the owner task brings up the
//! native endpoint and Yggdrasil.

use std::future::Future;
use std::net::SocketAddrV4;

use crate::config::NetworkSettings;
use crate::startup::StartupError;

use super::SharedResourcesStart;

/// The bootstrap nodes of Mainline, or why no name resolved.
pub(super) type Names = Result<Vec<SocketAddrV4>, StartupError>;

/// A start that ended because its names did not resolve.
#[derive(Debug)]
pub(crate) struct Unnamed {
    pub(crate) error: StartupError,
    /// Everything started is joined; otherwise a later call repeats the close.
    pub(crate) closed: bool,
}

impl SharedResourcesStart {
    /// Drives `resolution` if the start awaits names, else drops it unpolled. Returns the
    /// resolved settings; a failure first closes and joins what was started.
    /// cancel-safe: YES — nothing is handed over before the resolution ends, and a later
    /// call drives a fresh one or resumes the close.
    pub(crate) async fn name_bootstrap(
        &mut self,
        resolution: impl Future<Output = Result<Option<NetworkSettings>, StartupError>>,
    ) -> Result<Option<NetworkSettings>, Unnamed> {
        let mut named = None;
        if self.names.is_some() {
            let resolved = resolution.await;
            let owner = self.names.take().expect("presence checked above");
            // A failed send means the owner already ended; `wait` reports why.
            match resolved {
                Ok(network) => {
                    let bootstrap = network
                        .as_ref()
                        .and_then(NetworkSettings::mainline)
                        .map_or_else(Vec::new, |mainline| mainline.bootstrap().to_vec());
                    let _ = owner.send(Ok(bootstrap));
                    named = network;
                }
                Err(error) => {
                    self.names_failure = Some(error.clone());
                    let _ = owner.send(Err(error));
                }
            }
        }
        let Some(error) = self.names_failure.clone() else {
            return Ok(named);
        };
        // The resolution's error is the answer; the close keeps its own on the handle.
        let _ = self.shutdown().await;
        Err(Unnamed {
            error,
            closed: !self.shutdown_pending(),
        })
    }

    #[cfg(test)]
    pub(crate) fn awaits_names(&self) -> bool {
        self.names.is_some()
    }
}
