#![deny(unsafe_code)]
#![doc = "Minimal platform-native helpers for owner-only-private file creation and"]
#![doc = "IPv4 hop probing."]
#![doc = ""]
#![doc = "This crate exists because `std::fs` cannot attach a security descriptor"]
#![doc = "(DACL) at file-creation time, and the SDK root crate must keep"]
#![doc = "`#![forbid(unsafe_code)]`. Platform FFI surfaces are isolated in"]
#![doc = "platform-specific modules which expose only safe functions operating on"]
#![doc = "[`std::fs::File`](std::fs::File) and [`std::path::Path`](std::path::Path) — raw handles and pointers are"]
#![doc = "never part of the public API, with one exception:"]
#![doc = "[`filedialog::open_picture`] and [`filedialog::save_picture`] take the owner"]
#![doc = "window's handle as a bare `isize`,"]
#![doc = "which the system validates and this process never dereferences."]
#![doc = ""]
#![doc = "On targets without a supported platform module this crate compiles as an"]
#![doc = "(almost) empty library; callers are expected to cfg-gate on the target"]
#![doc = "platform. No stubs are provided, except that [`filedialog`] answers"]
#![doc = "\"not available\" where there is no dialog."]

pub mod filedialog;

#[cfg(windows)]
pub mod winfile;

#[cfg(any(windows, target_os = "linux", target_os = "android"))]
pub mod trace;
