#![forbid(unsafe_code)]

//! The messenger example application for the Sha'ar SDK: the reference consumer of the
//! SDK. `core` is pure, `bridge` is the typed contract with the page, and `runtime` runs both over
//! the SDK; the crate owns no window.

pub mod bridge;
pub mod core;
pub mod runtime;
pub mod store;
