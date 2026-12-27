// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Windows gives a main thread 1 MiB, an eighth of what Linux and Android give. The composed
//! startup of a debug build needs more than that (seen on QUIC 1.7, 2026-12-27: the Server died
//! with "thread 'main' has overflowed its stack"), so the executables reserve 8 MiB.

const RESERVE: u32 = 8 * 1024 * 1024;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/STACK:{RESERVE}");
    } else {
        println!("cargo:rustc-link-arg-bins=-Wl,--stack,{RESERVE}");
    }
}
