//! The messenger's state on disk. Every call here blocks: run it off the async executor.

pub mod disk;
mod seal;
#[cfg(test)]
mod tests;
pub mod vault;
