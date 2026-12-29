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
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::sync::Arc;
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::runtime::data::{Clock, PicturePicker, SaveError};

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

/// The native file dialogs, modal to the window `owner`.
#[cfg(windows)]
#[derive(Clone, Copy, Debug)]
pub struct DialogPicker {
    owner: isize,
}

#[cfg(windows)]
impl PicturePicker for DialogPicker {
    async fn pick(&self) -> Option<Box<dyn Read + Send>> {
        let owner = self.owner;
        on_dialog_thread(move || picked(shaar_platform::filedialog::open_picture(owner)))
            .await
            .unwrap_or_else(|error| picked(Err(error)))
    }

    async fn pick_keys(&self) -> Option<Box<dyn Read + Send>> {
        let owner = self.owner;
        on_dialog_thread(move || picked(shaar_platform::filedialog::open_keys(owner)))
            .await
            .unwrap_or_else(|error| picked(Err(error)))
    }

    async fn save_keys(&self, file: Vec<u8>, writing: Arc<AtomicBool>) -> Result<(), SaveError> {
        let owner = self.owner;
        let choice = on_dialog_thread(move || shaar_platform::filedialog::save_keys(owner))
            .await
            .unwrap_or_else(Err);
        // From here on the write ends on its own thread, whoever waits.
        writing.store(true, Ordering::Release);
        on_dialog_thread(move || replaced(choice, &file))
            .await
            .unwrap_or(Err(SaveError::Failed))
    }

    async fn save(&self, picture: Vec<u8>) -> Result<(), SaveError> {
        let owner = self.owner;
        on_dialog_thread(move || written(shaar_platform::filedialog::save_picture(owner), &picture))
            .await
            .unwrap_or_else(|error| written(Err(error), &[]))
    }
}

/// A dialog blocks until the user closes it, so it has a thread of its own. A given-up wait
/// leaves the dialog open; it ends with the process at the latest.
#[cfg(windows)]
async fn on_dialog_thread<T: Send + 'static>(
    call: impl FnOnce() -> T + Send + 'static,
) -> io::Result<T> {
    let (answer, done) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("shaar-file-dialog".to_owned())
        .spawn(move || {
            // Refused only when nobody waits any more.
            let _ = answer.send(call());
        })?;
    // A thread that ends without an answer has panicked.
    done.await.map_err(|_| io::ErrorKind::Other.into())
}

/// Writes `picture` to the file of a save dialog's answer; a cancel writes nothing. The
/// dialog has already asked about an existing file.
pub fn written(choice: io::Result<Option<PathBuf>>, picture: &[u8]) -> Result<(), SaveError> {
    saved(choice, picture, write_file)
}

/// As [`written`] for the keys file, but an existing file is replaced whole or kept.
pub fn replaced(choice: io::Result<Option<PathBuf>>, file: &[u8]) -> Result<(), SaveError> {
    saved(choice, file, replace_file)
}

fn saved(
    choice: io::Result<Option<PathBuf>>,
    bytes: &[u8],
    write: fn(&Path, &[u8]) -> io::Result<()>,
) -> Result<(), SaveError> {
    let wrote = match choice {
        Ok(None) => return Err(SaveError::Cancelled),
        Ok(Some(path)) => write(&path, bytes),
        Err(error) if error.kind() == io::ErrorKind::Unsupported => {
            return Err(SaveError::Unavailable);
        }
        Err(error) => Err(error),
    };
    wrote.map_err(|error| {
        // The kind only: a path is the user's.
        eprintln!(
            "shaar-messenger: the file could not be saved: {}",
            error.kind()
        );
        SaveError::Failed
    })
}

/// The dialog also takes the name of a device or a pipe: nothing is written to one.
fn write_file(path: &Path, picture: &[u8]) -> io::Result<()> {
    #[cfg(windows)]
    if names_a_device(path)? {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    std::fs::write(path, picture)
}

/// Writes a sibling temporary file and renames it over `path`; no device or pipe is taken.
fn replace_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    #[cfg(windows)]
    if names_a_device(path)? {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut name = path
        .file_name()
        .ok_or(io::ErrorKind::InvalidInput)?
        .to_os_string();
    name.push(format!(".tmp-{}", std::process::id()));
    let temporary = path.with_file_name(name);
    let mut file = File::options()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    let wrote = file.write_all(bytes).and_then(|()| file.sync_all());
    // Closed before the rename, which Windows refuses for an open file.
    drop(file);
    let done = wrote.and_then(|()| std::fs::rename(&temporary, path));
    if done.is_err() {
        // The first failure is the one reported.
        let _ = std::fs::remove_file(&temporary);
    }
    done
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
                "shaar-messenger: the file could not be opened: {}",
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

#[cfg(test)]
mod save_tests {
    use std::fs;
    use std::io;
    use std::path::PathBuf;

    use super::{replaced, written};
    use crate::runtime::data::SaveError;

    #[test]
    fn a_save_writes_the_chosen_file_and_nothing_otherwise() {
        let name = format!("shaar-save-{}", std::process::id());
        let folder = std::env::temp_dir().join(name);
        fs::create_dir(&folder).expect("a new folder");
        let file = folder.join("code.png");
        let entries = || fs::read_dir(&folder).expect("the folder").count();

        assert_eq!(written(Ok(None), b"new"), Err(SaveError::Cancelled));
        let none = Err(io::ErrorKind::Unsupported.into());
        assert_eq!(written(none, b"new"), Err(SaveError::Unavailable));
        let refused = Err(io::ErrorKind::Other.into());
        assert_eq!(written(refused, b"new"), Err(SaveError::Failed));
        assert_eq!(entries(), 0);

        for picture in [&b"a longer first one"[..], b"second"] {
            assert_eq!(written(Ok(Some(file.clone())), picture), Ok(()));
            assert_eq!(fs::read(&file).expect("written"), picture);
        }
        let mut unwritable = vec![folder.clone(), folder.join("missing").join("code.png")];
        if cfg!(windows) {
            unwritable.push(PathBuf::from("NUL"));
        }
        for path in unwritable {
            assert_eq!(written(Ok(Some(path)), b"new"), Err(SaveError::Failed));
        }
        assert_eq!(entries(), 1);

        assert_eq!(replaced(Ok(None), b"keys"), Err(SaveError::Cancelled));
        let keys = folder.join("all.shaarkeys");
        for sealed in [&b"a longer first one"[..], b"second"] {
            assert_eq!(replaced(Ok(Some(keys.clone())), sealed), Ok(()));
            assert_eq!(fs::read(&keys).expect("written"), sealed);
        }
        let taken = folder.join("taken");
        fs::create_dir(&taken).expect("a folder in the way");
        let mut unwritable = vec![taken, folder.join("missing").join("all.shaarkeys")];
        if cfg!(windows) {
            unwritable.push(PathBuf::from("NUL"));
        }
        for path in unwritable {
            assert_eq!(replaced(Ok(Some(path)), b"new"), Err(SaveError::Failed));
        }
        // The two files and the folder: no temporary file is left.
        assert_eq!(entries(), 3);
        fs::remove_dir_all(&folder).expect("removed");
    }
}
