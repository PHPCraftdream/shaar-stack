//! The native open-file and save-file dialogs for one PNG picture or one keys file.
//!
//! Windows with the `file-dialog` feature has it; everywhere else the answer is "not
//! available".

use std::io;
use std::path::PathBuf;

#[cfg(all(windows, any(test, feature = "file-dialog")))]
#[allow(unsafe_code)]
mod windows_ffi;

/// Shows the dialog and waits until the user closes it, so call it on a thread that may block.
/// `owner` is the handle of the window the dialog is modal to, or zero for none. `Ok(None)` is
/// a cancel.
///
/// # Errors
///
/// [`io::ErrorKind::Unsupported`] where there is no dialog, [`io::ErrorKind::InvalidData`] for
/// a path longer than any Windows path, [`io::ErrorKind::Other`] when the system refuses.
pub fn open_picture(owner: isize) -> io::Result<Option<PathBuf>> {
    #[cfg(all(windows, any(test, feature = "file-dialog")))]
    {
        windows_ffi::open_picture(owner)
    }
    #[cfg(not(all(windows, any(test, feature = "file-dialog"))))]
    {
        let _ = owner;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the file dialog is not available",
        ))
    }
}

/// Shows the save dialog, with a suggested name, and waits until the user closes it, so call
/// it on a thread that may block. `owner` is as for [`open_picture`]. The dialog itself asks
/// before an existing file is chosen. Nothing is written here. `Ok(None)` is a cancel.
///
/// # Errors
///
/// As for [`open_picture`].
pub fn save_picture(owner: isize) -> io::Result<Option<PathBuf>> {
    #[cfg(all(windows, any(test, feature = "file-dialog")))]
    {
        windows_ffi::save_picture(owner)
    }
    #[cfg(not(all(windows, any(test, feature = "file-dialog"))))]
    {
        let _ = owner;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the file dialog is not available",
        ))
    }
}

/// [`open_picture`] for a keys file (`*.shaarkeys`).
///
/// # Errors
///
/// As for [`open_picture`].
pub fn open_keys(owner: isize) -> io::Result<Option<PathBuf>> {
    #[cfg(all(windows, any(test, feature = "file-dialog")))]
    {
        windows_ffi::open_keys(owner)
    }
    #[cfg(not(all(windows, any(test, feature = "file-dialog"))))]
    {
        let _ = owner;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the file dialog is not available",
        ))
    }
}

/// [`save_picture`] for a keys file: the suggested name and the added extension are those of
/// `*.shaarkeys`.
///
/// # Errors
///
/// As for [`open_picture`].
pub fn save_keys(owner: isize) -> io::Result<Option<PathBuf>> {
    #[cfg(all(windows, any(test, feature = "file-dialog")))]
    {
        windows_ffi::save_keys(owner)
    }
    #[cfg(not(all(windows, any(test, feature = "file-dialog"))))]
    {
        let _ = owner;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the file dialog is not available",
        ))
    }
}

/// Pairs of a label and a pattern, each ended by a zero; one more zero ends the list.
#[cfg(all(windows, any(test, feature = "file-dialog")))]
const FILTER: &str = "PNG pictures (*.png)\0*.png\0All files (*.*)\0*.*\0\0";

/// The only kind of file that is saved.
#[cfg(all(windows, any(test, feature = "file-dialog")))]
const SAVE_FILTER: &str = "PNG pictures (*.png)\0*.png\0\0";

/// The name the save dialog starts with.
#[cfg(all(windows, any(test, feature = "file-dialog")))]
const SUGGESTED_NAME: &str = "shaar-code.png";

/// `FNERR_BUFFERTOOSMALL`.
#[cfg(all(windows, any(test, feature = "file-dialog")))]
const BUFFER_TOO_SMALL: u32 = 0x3003;

/// What one dialog shows.
#[cfg(all(windows, any(test, feature = "file-dialog")))]
struct Kind {
    open_filter: &'static str,
    /// The only kind of file that is saved.
    save_filter: &'static str,
    /// Added to a name typed without one; ends with a zero.
    extension: &'static str,
    /// The name the save dialog starts with.
    name: &'static str,
}

#[cfg(all(windows, any(test, feature = "file-dialog")))]
const PICTURE: Kind = Kind {
    open_filter: FILTER,
    save_filter: SAVE_FILTER,
    extension: "png\0",
    name: SUGGESTED_NAME,
};

#[cfg(all(windows, any(test, feature = "file-dialog")))]
const KEYS: Kind = Kind {
    open_filter: "Shaar keys (*.shaarkeys)\0*.shaarkeys\0All files (*.*)\0*.*\0\0",
    save_filter: "Shaar keys (*.shaarkeys)\0*.shaarkeys\0\0",
    extension: "shaarkeys\0",
    name: "shaar-keys.shaarkeys",
};

/// Runs `show` and puts the process's current directory back, which the open dialog can move
/// despite any flag. A directory that cannot be read or restored is left as it is.
#[cfg(all(windows, any(test, feature = "file-dialog")))]
fn keeping_current_dir<T>(show: impl FnOnce() -> T) -> T {
    restoring(std::env::current_dir, std::env::set_current_dir, show)
}

#[cfg(all(windows, any(test, feature = "file-dialog")))]
fn restoring<T>(
    read: impl FnOnce() -> io::Result<PathBuf>,
    set: impl FnOnce(PathBuf) -> io::Result<()>,
    show: impl FnOnce() -> T,
) -> T {
    let before = read();
    let shown = show();
    if let Ok(before) = before {
        let _ = set(before);
    }
    shown
}

/// The path the dialog wrote, up to its zero. Unpaired surrogates of a name are kept.
#[cfg(all(windows, any(test, feature = "file-dialog")))]
fn chosen_path(buffer: &[u16]) -> io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;

    match buffer.iter().position(|&unit| unit == 0) {
        Some(end) if end > 0 => Ok(std::ffi::OsString::from_wide(&buffer[..end]).into()),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// What a dialog that returned no file means, by its extended error code.
#[cfg(all(windows, any(test, feature = "file-dialog")))]
fn no_file(code: u32) -> io::Result<Option<PathBuf>> {
    match code {
        0 => Ok(None),
        BUFFER_TOO_SMALL => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the chosen path is too long",
        )),
        code => Err(io::Error::other(format!("file dialog error {code:#06x}"))),
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::ffi::OsString;
    use std::io::ErrorKind;
    use std::os::windows::ffi::OsStringExt;

    use super::{BUFFER_TOO_SMALL, KEYS, PICTURE, chosen_path, no_file, restoring};

    /// The process's directory is not touched: other tests share it.
    #[test]
    fn the_directory_read_before_a_dialog_is_set_after_it_whatever_it_answers() {
        use std::cell::RefCell;
        use std::io;
        use std::path::PathBuf;

        for answer in [Ok(Some(1)), Ok(None), Err(ErrorKind::Other)] {
            let steps = RefCell::new(Vec::new());
            let got = restoring(
                || {
                    steps.borrow_mut().push("read".to_owned());
                    Ok(PathBuf::from("before"))
                },
                |path| {
                    steps.borrow_mut().push(format!("set {}", path.display()));
                    Err(io::ErrorKind::NotFound.into())
                },
                || {
                    steps.borrow_mut().push("show".to_owned());
                    answer
                },
            );
            assert_eq!(got, answer);
            assert_eq!(steps.into_inner(), ["read", "show", "set before"]);
        }
        let unread = restoring(
            || Err(io::ErrorKind::NotFound.into()),
            |_| panic!("nothing to restore"),
            || 7,
        );
        assert_eq!(unread, 7);
    }

    #[test]
    fn the_path_ends_at_the_first_zero_and_keeps_any_name() {
        // An unpaired surrogate is not Unicode.
        let name = [u16::from(b'a'), 0xD800, u16::from(b'b')];
        let buffer = [name[0], name[1], name[2], 0, u16::from(b'x'), 0];
        let path = chosen_path(&buffer).expect("path");
        assert_eq!(path.into_os_string(), OsString::from_wide(&name));
    }

    #[test]
    fn an_empty_or_unended_buffer_is_refused() {
        for buffer in [&[][..], &[0, 0], &[u16::from(b'a')]] {
            let error = chosen_path(buffer).expect_err("refused");
            assert_eq!(error.kind(), ErrorKind::InvalidData);
        }
    }

    #[test]
    fn a_cancel_is_told_from_a_failure() {
        assert!(no_file(0).expect("cancel").is_none());
        let long = no_file(BUFFER_TOO_SMALL).expect_err("too long");
        assert_eq!(long.kind(), ErrorKind::InvalidData);
        let failed = no_file(0xFFFF).expect_err("dialog failure");
        assert_eq!(failed.kind(), ErrorKind::Other);
    }

    #[test]
    fn each_filter_is_pairs_ended_by_two_zeros() {
        for kind in [PICTURE, KEYS] {
            let extension = kind.extension.strip_suffix('\0').expect("a zero");
            assert!(kind.name.ends_with(&format!(".{extension}")));
            assert!(kind.save_filter.contains(&format!("*.{extension}\0")));
        }
        let filters = [
            PICTURE.open_filter,
            PICTURE.save_filter,
            KEYS.open_filter,
            KEYS.save_filter,
        ];
        for filter in filters {
            let parts = filter.strip_suffix("\0\0").expect("two zeros");
            assert_eq!(parts.split('\0').count() % 2, 0);
            assert!(parts.split('\0').all(|part| !part.is_empty()));
        }
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    #[test]
    fn there_is_no_dialog_here() {
        for dialog in [
            super::open_picture,
            super::save_picture,
            super::open_keys,
            super::save_keys,
        ] {
            let error = dialog(0).expect_err("not available");
            assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        }
    }
}
