//! The window of the example: the embedded page in the system web view over one
//! [`Runtime`](crate::runtime::Runtime). Only `shell` touches the window libraries and it is
//! built for Windows only; the rules it applies are here and are tested without a window.
//!
//! The runtime starts only after `unlock` has opened the encrypted store: addresses, keys,
//! contacts and history are kept in the state folder.

pub mod assets;
pub mod guard;
pub mod pump;
#[cfg(windows)]
mod shell;
#[cfg(test)]
mod tests;
pub mod unlock;

#[cfg(windows)]
pub use shell::run;

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::runtime::data::{Clock, PicturePicker};

/// Where the web view keeps its profile: under `local`, the local application data folder of
/// the user. `None` when that is not an absolute path, so that no profile is made elsewhere.
pub fn web_profile(local: Option<OsString>) -> Option<PathBuf> {
    own_folder(local, "messenger-web")
}

/// Where the store keeps its files: under `local`, with the rule of [`web_profile`].
pub fn state_folder(local: Option<OsString>) -> Option<PathBuf> {
    own_folder(local, "messenger-state")
}

fn own_folder(local: Option<OsString>, name: &str) -> Option<PathBuf> {
    let local = PathBuf::from(local?);
    local.is_absolute().then(|| local.join("shaar").join(name))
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

/// A picker of a runtime without a window: every pick is a closed one.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPicker;

impl PicturePicker for NoPicker {
    async fn pick(&self) -> Option<Box<dyn Read + Send>> {
        None
    }
}

/// The native open-file dialog, modal to the window `owner`.
#[cfg(windows)]
#[derive(Clone, Copy, Debug)]
pub struct DialogPicker {
    owner: isize,
}

#[cfg(windows)]
impl PicturePicker for DialogPicker {
    async fn pick(&self) -> Option<Box<dyn Read + Send>> {
        let (answer, chosen) = tokio::sync::oneshot::channel();
        let owner = self.owner;
        // The dialog blocks until the user closes it, so it has a thread of its own. A given-up
        // wait leaves the dialog open; it ends with the process at the latest.
        let spawned = std::thread::Builder::new()
            .name("shaar-file-dialog".to_owned())
            .spawn(move || {
                let choice = shaar_platform::filedialog::open_picture(owner);
                // Refused only when nobody waits any more.
                let _ = answer.send(picked(choice));
            });
        match spawned {
            // A thread that ends without an answer has panicked.
            Ok(_) => chosen
                .await
                .unwrap_or_else(|_| picked(Err(io::ErrorKind::Other.into()))),
            Err(error) => picked(Err(error)),
        }
    }
}

/// What a dialog's answer hands to the runtime: nothing for a cancel, else the chosen file.
/// A failure is a reader that fails, so that it is not reported as a cancel. The runtime
/// bounds how much of the file it reads.
pub fn picked(choice: io::Result<Option<PathBuf>>) -> Option<Box<dyn Read + Send>> {
    match choice.and_then(|path| path.as_deref().map(regular_file).transpose()) {
        Ok(file) => file.map(|file| Box::new(file) as Box<dyn Read + Send>),
        Err(error) => {
            // The kind only: a path is the user's.
            eprintln!(
                "shaar-messenger: the picture could not be opened: {}",
                error.kind()
            );
            Some(Box::new(Unreadable))
        }
    }
}

/// Opens a file of a disk; the dialog also takes the name of a device or a pipe.
fn regular_file(path: &Path) -> io::Result<File> {
    // Before the open: a device or a pipe may pass as a file once it is open.
    #[cfg(windows)]
    if names_a_device(path)? {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

/// Whether `path` names a device or a pipe, also by a reserved name such as `NUL`.
#[cfg(windows)]
fn names_a_device(path: &Path) -> io::Result<bool> {
    use std::path::{Component, Prefix};

    // The full path of a reserved name starts with `\\.\`.
    let full = std::path::absolute(path)?;
    let Some(Component::Prefix(prefix)) = full.components().next() else {
        return Ok(false);
    };
    Ok(match prefix.kind() {
        Prefix::DeviceNS(_) => true,
        // A volume by its GUID is an ordinary disk; `\\?\pipe` and the like are not.
        Prefix::Verbatim(name) => !name.to_string_lossy().starts_with("Volume{"),
        Prefix::UNC(_, share) | Prefix::VerbatimUNC(_, share) => {
            share.eq_ignore_ascii_case("pipe") || share.eq_ignore_ascii_case("mailslot")
        }
        _ => false,
    })
}

struct Unreadable;

impl Read for Unreadable {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::Other.into())
    }
}
