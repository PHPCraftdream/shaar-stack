//! The window of the example: the embedded page in the system web view over one
//! [`Runtime`](crate::runtime::Runtime). Only `shell` touches the window libraries and it is
//! built for Windows only; the rules it applies are here and are tested without a window.
//!
//! Nothing is kept on disk yet: the page has no way to ask for the password of the store, so
//! addresses, keys and history are in memory and are gone when the window closes.

pub mod assets;
pub mod guard;
pub mod pump;
#[cfg(windows)]
mod shell;
#[cfg(test)]
mod tests;

#[cfg(windows)]
pub use shell::run;

use std::ffi::OsString;
use std::io::Read;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::runtime::data::{Clock, PicturePicker};

/// Where the web view keeps its profile: under `local`, the local application data folder of
/// the user. `None` when that is not an absolute path, so that no profile is made elsewhere.
pub fn web_profile(local: Option<OsString>) -> Option<PathBuf> {
    let local = PathBuf::from(local?);
    local
        .is_absolute()
        .then(|| local.join("shaar").join("messenger-web"))
}

/// The wall clock of the machine.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn unix_seconds(&self) -> u64 {
        // A clock set before 1970 stamps zero.
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs())
    }
}

/// The window has no file dialog: every pick is a closed one.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPicker;

impl PicturePicker for NoPicker {
    async fn pick(&self) -> Option<Box<dyn Read + Send>> {
        None
    }
}
