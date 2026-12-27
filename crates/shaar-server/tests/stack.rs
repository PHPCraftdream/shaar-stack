// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! The built executables reserve the main thread stack that the other systems give by default.
//! Windows only: the reservation is a field of the executable's header.

#![cfg(windows)]

/// `SizeOfStackReserve` of a 64-bit executable.
fn stack_reserve(path: &str) -> u64 {
    let image = std::fs::read(path).expect("the built executable");
    let number = |at: usize, size: usize| {
        let mut bytes = [0_u8; 8];
        bytes[..size].copy_from_slice(&image[at..at + size]);
        u64::from_le_bytes(bytes)
    };
    let header = usize::try_from(number(0x3c, 4)).expect("header offset");
    assert_eq!(
        &image[header..header + 4],
        b"PE\0\0",
        "a portable executable"
    );
    // The signature, then the 20-byte file header, then the optional header.
    let optional = header + 24;
    assert_eq!(number(optional, 2), 0x20b, "a 64-bit executable");
    number(optional + 72, 8)
}

#[test]
fn the_executables_reserve_an_8_mib_main_thread_stack() {
    let executables: &[&str] = &[
        env!("CARGO_BIN_EXE_shaar-server"),
        #[cfg(feature = "unified")]
        env!("CARGO_BIN_EXE_shaar"),
    ];
    for path in executables {
        assert!(stack_reserve(path) >= 8 * 1024 * 1024, "{path}");
    }
}
