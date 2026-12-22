//! Runs the messenger core over the SDK: one owner task, one task per live session, and
//! bounded text channels to the window.

pub mod data;
pub mod net;
#[cfg(test)]
mod tests;
