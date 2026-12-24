//! `GetOpenFileNameW` and `GetSaveFileNameW` in a single-threaded COM apartment. No hook and no template, so the
//! system calls no Rust code.

use std::io;
use std::marker::PhantomData;
use std::path::PathBuf;
use std::ptr;

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
};
use windows_sys::Win32::UI::Controls::Dialogs::{
    CommDlgExtendedError, GetOpenFileNameW, GetSaveFileNameW, OFN_DONTADDTORECENT, OFN_EXPLORER,
    OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_NOREADONLYRETURN,
    OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};

use super::{KEYS, Kind, PICTURE, chosen_path, keeping_current_dir, no_file};

/// The longest path of Windows in UTF-16 units, with its zero.
const PATH_UNITS: u32 = 32_768;

/// An existing file is chosen only after the dialog's own question.
const SAVE_FLAGS: u32 = OFN_EXPLORER
    | OFN_OVERWRITEPROMPT
    | OFN_PATHMUSTEXIST
    | OFN_NOREADONLYRETURN
    | OFN_HIDEREADONLY
    | OFN_NOCHANGEDIR
    | OFN_DONTADDTORECENT;

/// One successful `CoInitializeEx`, undone on drop. Not `Send`: it belongs to its thread.
struct Apartment(PhantomData<*const ()>);

impl Apartment {
    fn enter() -> io::Result<Self> {
        let model = (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32;
        // SAFETY: the reserved pointer is null as required and the flags are documented ones.
        let status = unsafe { CoInitializeEx(ptr::null(), model) };
        // A negative status took no reference, so nothing is to be undone.
        if status < 0 {
            return Err(io::Error::other(format!("COM refused: {status:#010x}")));
        }
        Ok(Self(PhantomData))
    }
}

impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: the value exists only after a successful `CoInitializeEx` and cannot leave
        // that thread, so this is its one matching call.
        unsafe { CoUninitialize() }
    }
}

pub(super) fn open_picture(owner: isize) -> io::Result<Option<PathBuf>> {
    open(owner, &PICTURE)
}

pub(super) fn open_keys(owner: isize) -> io::Result<Option<PathBuf>> {
    open(owner, &KEYS)
}

fn open(owner: isize, kind: &Kind) -> io::Result<Option<PathBuf>> {
    let _apartment = Apartment::enter()?;
    let filter: Vec<u16> = kind.open_filter.encode_utf16().collect();
    let mut file = vec![0_u16; PATH_UNITS as usize];
    let mut request = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        // Only a number here: the system checks it and dereferences nothing of ours.
        hwndOwner: owner as HWND,
        lpstrFilter: filter.as_ptr(),
        lpstrFile: file.as_mut_ptr(),
        nMaxFile: PATH_UNITS,
        Flags: OFN_EXPLORER
            | OFN_FILEMUSTEXIST
            | OFN_PATHMUSTEXIST
            | OFN_HIDEREADONLY
            | OFN_DONTADDTORECENT,
        ..Default::default()
    };
    keeping_current_dir(|| {
        // SAFETY: `request` states its own size and all its other pointers are null. `filter`
        // ends with two zeros; `file` is writable for `nMaxFile` units and starts with a zero.
        // Both buffers and `request` outlive the call, which is synchronous and keeps no
        // pointer.
        if unsafe { GetOpenFileNameW(&raw mut request) } != 0 {
            return chosen_path(&file).map(Some);
        }
        // SAFETY: takes nothing; read on the same thread right after the failed call.
        no_file(unsafe { CommDlgExtendedError() })
    })
}

/// The buffer of the save dialog: the suggested name, then zeros up to `PATH_UNITS`.
fn suggested_file(name: &str) -> Vec<u16> {
    let mut file: Vec<u16> = name.encode_utf16().collect();
    file.resize(PATH_UNITS as usize, 0);
    file
}

pub(super) fn save_picture(owner: isize) -> io::Result<Option<PathBuf>> {
    save(owner, &PICTURE)
}

pub(super) fn save_keys(owner: isize) -> io::Result<Option<PathBuf>> {
    save(owner, &KEYS)
}

fn save(owner: isize, kind: &Kind) -> io::Result<Option<PathBuf>> {
    let _apartment = Apartment::enter()?;
    let filter: Vec<u16> = kind.save_filter.encode_utf16().collect();
    // Added to a name typed without one, before the dialog asks about an existing file.
    let extension: Vec<u16> = kind.extension.encode_utf16().collect();
    let mut file = suggested_file(kind.name);
    let mut request = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        // Only a number here: the system checks it and dereferences nothing of ours.
        hwndOwner: owner as HWND,
        lpstrFilter: filter.as_ptr(),
        lpstrFile: file.as_mut_ptr(),
        nMaxFile: PATH_UNITS,
        lpstrDefExt: extension.as_ptr(),
        Flags: SAVE_FLAGS,
        ..Default::default()
    };
    // SAFETY: `request` states its own size and all its other pointers are null. `filter` ends
    // with two zeros and `extension` with one; `file` is writable for `nMaxFile` units and
    // holds a zero-ended name. All buffers and `request` outlive the call, which is
    // synchronous and keeps no pointer.
    if unsafe { GetSaveFileNameW(&raw mut request) } != 0 {
        return chosen_path(&file).map(Some);
    }
    // SAFETY: takes nothing; read on the same thread right after the failed call.
    no_file(unsafe { CommDlgExtendedError() })
}

#[cfg(test)]
mod tests {
    use std::ptr;
    use std::thread;

    use windows_sys::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};

    use super::{
        Apartment, KEYS, OFN_OVERWRITEPROMPT, PATH_UNITS, PICTURE, SAVE_FLAGS, chosen_path,
        suggested_file,
    };

    #[test]
    fn the_save_buffer_holds_the_suggested_name_and_has_the_full_size() {
        for kind in [PICTURE, KEYS] {
            let file = suggested_file(kind.name);
            assert_eq!(file.len(), PATH_UNITS as usize);
            let name = chosen_path(&file).expect("a zero-ended name");
            assert_eq!(name.as_os_str(), kind.name);
        }
        assert_ne!(SAVE_FLAGS & OFN_OVERWRITEPROMPT, 0);
    }

    /// Joins the multithreaded apartment; zero means the thread held no apartment before.
    fn join_multithreaded() -> i32 {
        // SAFETY: the reserved pointer is null and the flag is a documented one; each caller
        // undoes a success on the same thread.
        unsafe { CoInitializeEx(ptr::null(), COINIT_MULTITHREADED as u32) }
    }

    fn leave() {
        // SAFETY: called once after a successful `join_multithreaded` on this thread.
        unsafe { CoUninitialize() }
    }

    #[test]
    fn nested_entries_are_all_undone_by_their_drops() {
        let case = thread::spawn(|| {
            let outer = Apartment::enter().expect("first entry");
            let inner = Apartment::enter().expect("nested entry");
            drop(inner);
            assert!(join_multithreaded() < 0, "the outer entry is still held");
            drop(outer);
            assert_eq!(join_multithreaded(), 0, "no entry is left");
            leave();
        });
        case.join().expect("case");
    }

    #[test]
    fn a_multithreaded_thread_is_refused_and_left_as_it_was() {
        let case = thread::spawn(|| {
            assert_eq!(join_multithreaded(), 0);
            assert!(Apartment::enter().is_err());
            leave();
            drop(Apartment::enter().expect("free again"));
        });
        case.join().expect("case");
    }
}
