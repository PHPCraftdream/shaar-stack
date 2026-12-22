//! The messenger's state on disk: what survives a restart. Every call that touches a file
//! blocks: run it off the async executor.

pub mod disk;
pub mod journal;
mod seal;
#[cfg(test)]
mod tests;
pub mod vault;
