#![forbid(unsafe_code)]

//! The messenger example application for the Sha'ar SDK: the reference consumer of the
//! SDK. This crate is its pure core; it owns no window and performs no network I/O of its own.

pub mod bridge;
pub mod core;
