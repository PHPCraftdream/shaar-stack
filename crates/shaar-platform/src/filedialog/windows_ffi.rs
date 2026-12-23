//! `GetOpenFileNameW` in a single-threaded COM apartment. No hook and no template, so the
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
    CommDlgExtendedError, GetOpenFileNameW, OFN_DONTADDTORECENT, OFN_EXPLORER, OFN_FILEMUSTEXIST,
    OFN_HIDEREADONLY, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};

use super::{FILTER, chosen_path, no_file};

/// The longest path of Windows in UTF-16 units, with its zero.
const PATH_UNITS: u32 = 32_768;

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
    let _apartment = Apartment::enter()?;
    let filter: Vec<u16> = FILTER.encode_utf16().collect();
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
    // SAFETY: `request` states its own size and all its other pointers are null. `filter` ends
    // with two zeros; `file` is writable for `nMaxFile` units and starts with a zero. Both
    // buffers and `request` outlive the call, which is synchronous and keeps no pointer.
    if unsafe { GetOpenFileNameW(&raw mut request) } != 0 {
        return chosen_path(&file).map(Some);
    }
    // SAFETY: takes nothing; read on the same thread right after the failed call.
    no_file(unsafe { CommDlgExtendedError() })
}
