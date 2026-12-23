#![forbid(unsafe_code)]

//! The messenger example application for the Sha'ar SDK: the reference consumer of the
//! SDK. `core` is pure, `bridge` is the typed contract with the page, `runtime` runs both over
//! the SDK, and `window` shows the page in the system web view (Windows only).

pub mod bridge;
pub mod core;
pub mod runtime;
pub mod store;
pub mod window;
