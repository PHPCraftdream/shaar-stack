#![forbid(unsafe_code)]

//! The window of the messenger example. It exists only for Windows.

use std::process::ExitCode;

#[cfg(windows)]
fn main() -> ExitCode {
    match shaar_messenger::window::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("shaar-messenger: {reason}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(windows))]
fn main() -> ExitCode {
    eprintln!("shaar-messenger: the window exists only for Windows");
    ExitCode::FAILURE
}
